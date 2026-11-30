using System.Text.Json;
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
///
/// Phase 3: enumeration runs through FullScanWalker (safe reparse policy,
/// dedupe, long paths, every skip recorded); Full Scan starts from the root
/// of every included local volume (ScanVolumes); NTFS alternate data streams
/// are enumerated and scanned (full/custom); coverage is reported in the
/// ScanCoverageDto with a final status in the spec vocabulary
/// (ScanFinalStatus); interrupted scans leave a checkpoint that a later
/// scan.start with resume=true continues; the quarantine store is excluded
/// from recursive scanning and verified by independent integrity check.
/// </summary>
public sealed class ScanManager
{
    private readonly EngineBridge _engine;
    private readonly EventLog _log;
    private readonly QuarantineStore _quarantine;
    private readonly StateStore _state;
    private readonly object _lock = new object();
    private ScanStatusResult _status = new ScanStatusResult { State = "idle", Message = "No scan has run yet." };
    /// <summary>v0.9.2: measured scan rate over a rolling window of real progress (ScanRateTracker); reset at every scan start, fed from SetStatus, cleared whenever the scan is not running.</summary>
    private readonly ScanRateTracker _rateTracker = new ScanRateTracker();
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
        get
        {
            lock (_lock)
            {
                ScanStatusResult clone = Clone(_status);
                if (_status.State != "running")
                {
                    ScanCheckpoint? cp = TryLoadCheckpoint();
                    if (cp != null)
                    {
                        clone.InterruptedScanAvailable = true;
                        clone.InterruptedScanMode = cp.Mode;
                        clone.InterruptedScanDetail =
                            "A " + cp.Mode + " scan was interrupted at file " + cp.NextIndex +
                            " of " + cp.FilesTotal + " (started " + cp.StartedAtUtc.ToString("u") +
                            "). Start a " + cp.Mode + " scan with resume to continue it.";
                    }
                }
                return clone;
            }
        }
    }

    public bool IsRunning
    {
        get { lock (_lock) { return _status.State == "running"; } }
    }

    /// <summary>Starts a scan. Throws InvalidOperationException when one is already running or the request is invalid.</summary>
    public ScanStatusResult Start(string mode, string[]? paths) => Start(mode, paths, false);

    /// <summary>Starts a scan, optionally resuming the interrupted scan held in the checkpoint.</summary>
    public ScanStatusResult Start(string mode, string[]? paths, bool resume)
    {
        ScanCheckpoint? checkpoint = null;
        string[] roots;
        List<VolumeRecord>? volumes = null;
        if (resume)
        {
            checkpoint = TryLoadCheckpoint();
            if (checkpoint != null && checkpoint.Mode == mode)
            {
                roots = checkpoint.Roots;
            }
            else
            {
                // No usable checkpoint for this mode: fall back to a fresh
                // scan (documented in the IPC protocol — resume is a hint,
                // never a failure).
                checkpoint = null;
                roots = ResolveRoots(mode, paths, out volumes);
            }
        }
        else
        {
            roots = ResolveRoots(mode, paths, out volumes);
        }
        lock (_lock)
        {
            if (_status.State == "running")
                throw new InvalidOperationException("A scan is already running.");
            _scanCts = new CancellationTokenSource();
            _rateTracker.Reset();
            _status = new ScanStatusResult
            {
                State = "running",
                Mode = mode,
                StartedAtUtc = checkpoint?.StartedAtUtc ?? DateTimeOffset.UtcNow,
                Message = _engine.Available ? "Scan running." : "Engine unavailable."
            };
        }
        _log.Append("scan", "Scan started (" + mode + (checkpoint != null ? ", resuming interrupted scan" : "") + ").");
        var cts = _scanCts!;
        var cpSnapshot = checkpoint;
        var volumesSnapshot = volumes;
        Task.Run(delegate { RunScan(mode, roots, volumesSnapshot, cts.Token, cpSnapshot); });
        return Status;
    }

    public ScanStatusResult Cancel()
    {
        lock (_lock) { _scanCts?.Cancel(); }
        return Status;
    }

    private string[] ResolveRoots(string mode, string[]? paths, out List<VolumeRecord>? volumes)
    {
        volumes = null;
        switch (mode)
        {
            case "quick":
                // Real user profiles' high-risk folders (P1-003) — NOT the
                // service process's own (LocalSystem) special folders.
                return UserProfiles.QuickScanRoots();
            case "full":
                // Phase 3 §1: every supported local mounted volume, from
                // its root. The volume records travel with the scan so the
                // coverage report can account for the skipped ones too.
                volumes = ScanVolumes.Enumerate(_state.GetSettings().FullScanIncludeRemovable);
                string[] included = volumes.Where(v => v.Included).Select(v => v.Root).ToArray();
                if (included.Length == 0)
                    throw new ArgumentException("No local volumes are available for a full scan.");
                return included;
            case "custom":
                if (paths == null || paths.Length == 0)
                    throw new ArgumentException("A custom scan requires at least one path.");
                if (paths.Length > Protocol.MaxCustomPaths)
                    throw new ArgumentException("Too many custom paths (max " + Protocol.MaxCustomPaths + ").");
                foreach (string p in paths)
                    if (!Directory.Exists(LongPath.ForApi(p)) && !File.Exists(LongPath.ForApi(p)))
                        throw new ArgumentException("Scan path does not exist: " + p);
                return paths;
            default:
                throw new ArgumentException("Unknown scan mode: " + mode);
        }
    }

    private void RunScan(string mode, string[] roots, List<VolumeRecord>? volumes, CancellationToken ct, ScanCheckpoint? resumeFrom)
    {
        var settings = _state.GetSettings();
        if (settings.ScanLowPriority)
        {
            // Low-priority background mode (§9): the scan thread yields to
            // interactive work. The engine session is a child process; the
            // bounded-parallelism story is documented in docs/FULL_SCAN.md.
            try { Thread.CurrentThread.Priority = ThreadPriority.BelowNormal; } catch (Exception) { }
        }

        var detections = new List<DetectionDto>();
        var coverage = new ScanCoverageDto();
        var notes = new List<string>();
        long scanned = 0;
        long filesErrored = 0;
        long filesExcluded = 0;
        long filesPartiallyScanned = 0;
        long filesInaccessible = 0;
        long filesUnsupported = 0;
        long filesChanged = 0;
        long streamsDiscovered = 0;
        long streamsScanned = 0;
        long streamsSuspicious = 0;
        bool verificationRequired = false;
        bool truncated = false;
        int resumeSkip = 0;
        int processed = 0;
        DateTimeOffset startedAt = resumeFrom?.StartedAtUtc ?? DateTimeOffset.UtcNow;

        if (resumeFrom != null)
        {
            resumeSkip = resumeFrom.NextIndex;
            processed = resumeFrom.NextIndex;
            scanned = resumeFrom.Scanned;
            filesErrored = resumeFrom.Errored;
            filesExcluded = resumeFrom.Excluded;
            filesPartiallyScanned = resumeFrom.Partial;
            detections.AddRange(resumeFrom.Detections);
            if (resumeFrom.Coverage != null)
            {
                coverage = resumeFrom.Coverage;
                filesInaccessible = coverage.FilesInaccessible;
                filesUnsupported = coverage.FilesUnsupported;
                filesChanged = coverage.FilesChangedDuringScan;
                streamsDiscovered = coverage.StreamsDiscovered;
                streamsScanned = coverage.StreamsScanned;
                streamsSuspicious = coverage.StreamsSuspicious;
                truncated = coverage.EnumerationTruncated;
            }
        }
        coverage.Resumed = resumeFrom != null;
        SetStatus(delegate (ScanStatusResult s) { s.Coverage = coverage; });

        try
        {
            if (!_engine.Available)
            {
                // Honest terminal state: nothing was scanned, nothing was found,
                // because there is no engine to scan with.
                coverage.FinalStatus = ScanFinalStatus.ModePrefix(mode) + " incomplete";
                notes.Add("The detection engine binary is not installed; nothing was scanned.");
                coverage.Notes = notes.ToArray();
                SetStatus(delegate (ScanStatusResult s)
                {
                    s.State = "engine-unavailable";
                    s.FinishedAtUtc = DateTimeOffset.UtcNow;
                    s.Message = "The detection engine binary is not installed, so no files were scanned.";
                    s.Coverage = coverage;
                });
                _log.Append("scan", "Scan aborted: engine binary not installed.");
                return;
            }

            var exclusions = settings.Exclusions;
            bool adsEnabled = mode == "full" || mode == "custom";
            string quarantineDir = _quarantine.StoreDirectory;
            bool quarantineCovered = roots.Any(r =>
                FullScanWalker.IsUnder(quarantineDir, r) || FullScanWalker.IsUnder(r, quarantineDir));

            // ---- Exclusions in force (§8: named, never silent) ----
            var applied = new List<string>();
            foreach (string ex in exclusions)
                if (!string.IsNullOrWhiteSpace(ex) && applied.Count < 20)
                    applied.Add("Owner exclusion: " + ex);
            if (quarantineCovered)
                applied.Add("Quarantine store (" + quarantineDir + ") — excluded from recursive scanning; integrity verified separately.");
            coverage.ExclusionsApplied = applied.ToArray();

            // ---- Quarantine independent integrity check (§8) ----
            if (mode == "full" || quarantineCovered)
            {
                var (checkedCount, failedCount) = _quarantine.VerifyAllIntegrity();
                coverage.QuarantineItemsIntegrityChecked = checkedCount;
                coverage.QuarantineIntegrityFailures = failedCount;
                if (failedCount > 0)
                {
                    verificationRequired = true;
                    notes.Add("Quarantine integrity check failed for " + failedCount + " item(s); verification required.");
                }
            }

            // ---- Enumeration (FullScanWalker, per root for attribution) ----
            var walkState = new WalkState();
            var scanList = new List<(int RootIndex, string Path)>();
            var volumeDtos = new List<ScanVolumeCoverageDto>();
            if (resumeFrom?.Coverage?.Volumes is { Length: > 0 } savedVolumes)
            {
                // Resume: keep the interrupted run's per-volume accounting;
                // this run's attribution is added onto it below.
                volumeDtos.AddRange(savedVolumes);
            }
            else if (volumes != null)
            {
                foreach (VolumeRecord v in volumes)
                    volumeDtos.Add(new ScanVolumeCoverageDto
                    {
                        Root = v.Root, Label = v.Label, Format = v.Format,
                        Scanned = v.Included, SkipReason = v.SkipReason
                    });
            }
            long dirsDiscovered = 0, dirsScanned = 0, dirsInaccessible = 0;
            long filesDiscovered = 0, duplicateFiles = 0, reparseSkipped = 0;
            var perRootAnalyzed = new long[roots.Length];
            var perRootInaccessible = new long[roots.Length];

            for (int i = 0; i < roots.Length; i++)
            {
                if (ct.IsCancellationRequested) break;
                WalkOutcome outcome = FullScanWalker.Walk(
                    new[] { roots[i] }, ct,
                    quarantineCovered ? (dir => FullScanWalker.IsUnder(dir, quarantineDir)) : null,
                    LogWalkSkip, walkState);
                dirsDiscovered += outcome.DirsDiscovered;
                dirsScanned += outcome.DirsScanned;
                dirsInaccessible += outcome.DirsInaccessible;
                filesDiscovered += outcome.FilesDiscovered;
                duplicateFiles += outcome.DuplicateFilesSkipped;
                reparseSkipped += outcome.SkippedReparseDirectories;
                truncated = truncated || outcome.Truncated;
                foreach (string f in outcome.Files) scanList.Add((i, f));

                ScanVolumeCoverageDto? dto = volumeDtos.FirstOrDefault(d =>
                    string.Equals(d.Root, roots[i], StringComparison.OrdinalIgnoreCase));
                if (dto == null)
                {
                    dto = new ScanVolumeCoverageDto { Root = roots[i], Scanned = true, Format = SafeDriveFormat(roots[i]) };
                    volumeDtos.Add(dto);
                }
                if (resumeFrom == null)
                {
                    dto.FilesDiscovered += outcome.FilesDiscovered;
                    dto.DirectoriesInaccessible += outcome.DirsInaccessible;
                }

                // Progressive enumeration progress: on a multi-volume full
                // scan, enumerating one volume can take minutes — publish
                // the running totals after each root instead of leaving
                // FilesTotal at 0 until the last volume finishes.
                long totalSoFar = scanList.Count;
                long dirsInaccSoFar = dirsInaccessible;
                long dirsDiscSoFar = dirsDiscovered;
                long dirsScanSoFar = dirsScanned;
                long filesDiscSoFar = filesDiscovered;
                SetStatus(delegate (ScanStatusResult s)
                {
                    s.FilesTotal = totalSoFar;
                    s.DirectoriesInaccessible = (int)Math.Min(dirsInaccSoFar, int.MaxValue);
                    s.Message = "Enumerating " + roots[i] + " — " + totalSoFar + " file(s) discovered so far.";
                    if (s.Coverage != null && resumeFrom == null)
                    {
                        s.Coverage.DirectoriesDiscovered = dirsDiscSoFar;
                        s.Coverage.DirectoriesScanned = dirsScanSoFar;
                        s.Coverage.DirectoriesInaccessible = dirsInaccSoFar;
                        s.Coverage.FilesDiscovered = filesDiscSoFar;
                    }
                });
            }

            if (resumeFrom == null)
            {
                coverage.VolumesDiscovered = volumes != null ? volumes.Count : roots.Length;
                coverage.VolumesScanned = volumeDtos.Count(d => d.Scanned);
                coverage.DirectoriesDiscovered = dirsDiscovered;
                coverage.DirectoriesScanned = dirsScanned;
                coverage.DirectoriesInaccessible = dirsInaccessible;
                coverage.DirectoriesSkippedReparse = reparseSkipped;
                coverage.FilesDiscovered = filesDiscovered;
                coverage.FilesSkipped = duplicateFiles;
                coverage.EnumerationTruncated = truncated;
            }
            else if (scanList.Count != resumeFrom.FilesTotal)
            {
                notes.Add("The file set changed since the interruption (" + resumeFrom.FilesTotal +
                    " files then, " + scanList.Count + " now); resume continues by position in the re-enumerated list.");
            }
            coverage.Volumes = volumeDtos.ToArray();
            long dirsInaccessibleTotal = coverage.DirectoriesInaccessible;

            SetStatus(delegate (ScanStatusResult s)
            {
                s.FilesTotal = scanList.Count;
                s.DirectoriesInaccessible = (int)Math.Min(dirsInaccessibleTotal, int.MaxValue);
                s.Coverage = coverage;
                s.Message = "Scan running.";
            });

            // ---- Per-file scanning ----
            var ntfsCache = new Dictionary<string, bool>(StringComparer.OrdinalIgnoreCase);
            int index = 0;
            foreach (var (rootIndex, file) in scanList)
            {
                if (ct.IsCancellationRequested) break;
                index++;
                if (index <= resumeSkip) continue; // processed by the interrupted run
                processed = index;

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

                var preStat = StatFile(file);
                bool detectionHere = false;
                try
                {
                    // The scan cancellation token is threaded into the bridge
                    // so cancelling kills the in-flight engine process (P1-009).
                    var verdict = _engine.ScanFile(LongPath.ForApi(file), ct);
                    if (verdict.Verdict == "timeout" || verdict.Verdict == "error")
                    {
                        filesErrored++;
                        filesInaccessible++;
                        perRootInaccessible[rootIndex]++;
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
                        if (IsUnsupportedPartial(verdict.Detail)) filesUnsupported++;
                    }
                    else if (verdict.Verdict == "malicious" || verdict.Verdict == "suspicious" || verdict.Verdict == "pua")
                    {
                        detections.Add(BuildDetection(verdict, file, null));
                        detectionHere = true;
                        scanned++;
                        perRootAnalyzed[rootIndex]++;
                    }
                    else
                    {
                        // clean (and any other definitive verdict)
                        scanned++;
                        perRootAnalyzed[rootIndex]++;
                    }

                    // NTFS alternate data streams (§5): enumerated and
                    // scanned for full/custom scans on NTFS volumes.
                    if (adsEnabled && verdict.Verdict != "cancelled")
                    {
                        ScanStreams(file, ct, ntfsCache, detections,
                            ref streamsDiscovered, ref streamsScanned, ref streamsSuspicious);
                    }
                }
                catch (Exception ex)
                {
                    filesErrored++;
                    filesInaccessible++;
                    perRootInaccessible[rootIndex]++;
                    _log.Append("scan", "Engine error on file: " + ex.Message, file);
                }

                // Changed-during-scan (§2): the file's size/mtime moved
                // while it was being analyzed.
                var postStat = StatFile(file);
                if (preStat.Ok && postStat.Ok && (preStat.Length != postStat.Length || preStat.MtimeUtc != postStat.MtimeUtc))
                {
                    filesChanged++;
                    if (detectionHere) verificationRequired = true;
                }

                long done = scanned;
                long erroredSnapshot = filesErrored;
                long partialSnapshot = filesPartiallyScanned;
                long inaccessibleSnapshot = filesInaccessible;
                long unsupportedSnapshot = filesUnsupported;
                long changedSnapshot = filesChanged;
                SetStatus(delegate (ScanStatusResult s)
                {
                    s.FilesScanned = done;
                    s.FilesErrored = (int)erroredSnapshot;
                    s.FilesPartiallyScanned = (int)partialSnapshot;
                    if (s.Coverage != null)
                    {
                        s.Coverage.FilesFullyAnalyzed = done;
                        s.Coverage.FilesPartiallyAnalyzed = partialSnapshot;
                        s.Coverage.FilesInaccessible = inaccessibleSnapshot;
                        s.Coverage.FilesUnsupported = unsupportedSnapshot;
                        s.Coverage.FilesChangedDuringScan = changedSnapshot;
                    }
                });

                if (processed % 500 == 0)
                {
                    SyncCoverageCounters(coverage, scanned, filesPartiallyScanned, filesInaccessible,
                        filesUnsupported, filesChanged, streamsDiscovered, streamsScanned, streamsSuspicious,
                        detections.Count);
                    SaveCheckpoint(mode, roots, processed, scanList.Count, startedAt,
                        scanned, filesErrored, filesExcluded, filesPartiallyScanned,
                        detections, CloneCoverage(coverage));
                }
            }

            // ---- Special system areas (Full Scan only, §4) ----
            if (mode == "full" && !ct.IsCancellationRequested)
            {
                try
                {
                    var probe = SystemAreasProbe.Run();
                    coverage.SystemAreas = probe.Coverage;
                    foreach (string n in probe.Notes) notes.Add(n);
                    foreach (SystemAreaBinary bin in probe.Binaries)
                    {
                        if (ct.IsCancellationRequested) break;
                        if (roots.Any(r => FullScanWalker.IsUnder(bin.Path, r))) continue; // covered by the walk
                        if (IsExcluded(bin.Path, exclusions)) continue;
                        var v = _engine.ScanFile(LongPath.ForApi(bin.Path), ct);
                        if (v.Verdict == "malicious" || v.Verdict == "suspicious" || v.Verdict == "pua")
                        {
                            detections.Add(BuildDetection(v, bin.Path, bin.Area));
                            scanned++;
                        }
                        else if (v.Verdict == "error" || v.Verdict == "timeout") filesErrored++;
                        else if (v.Verdict == "partial") filesPartiallyScanned++;
                        else if (v.Verdict == "cancelled") break;
                        else scanned++;
                    }
                }
                catch (Exception ex)
                {
                    _log.Append("scan", "System areas probe failed: " + ex.Message);
                    notes.Add("System areas investigation failed: " + ex.Message);
                }
            }

            // Per-volume analyzed/inaccessible attribution (matched by root:
            // the DTO list can also hold discovered-but-unscanned volumes).
            for (int i = 0; i < roots.Length; i++)
            {
                ScanVolumeCoverageDto? dto = volumeDtos.FirstOrDefault(d =>
                    string.Equals(d.Root, roots[i], StringComparison.OrdinalIgnoreCase));
                if (dto == null) continue;
                dto.FilesFullyAnalyzed += perRootAnalyzed[i];
                dto.FilesInaccessible += perRootInaccessible[i];
            }

            // ---- Honesty notes (§3: what this scan does NOT cover) ----
            if (mode == "full")
            {
                notes.Add("Full Scan does not scan process memory. Use Protection > Process inspection for the separate, labelled process check.");
                notes.Add("Raw disk / boot-sector inspection is not included in this version; firmware is never scanned. See docs/FULL_SCAN.md.");
                if (volumes != null && volumes.Any(v => v.SkipReason != null && v.SkipReason.Contains("removable")))
                    notes.Add("A removable volume was not scanned because the removable-media policy setting is off.");
            }
            if (mode == "quick")
            {
                notes.Add("Quick Scan covers the high-risk locations of every user profile only — it is not a full-disk scan.");
                notes.Add("Alternate data streams are not enumerated in Quick Scan.");
            }
            if (mode == "custom")
                notes.Add("Custom Scan covers only the locations chosen for it.");
            if (resumeFrom != null)
                notes.Add("This scan resumed from the checkpoint of an interrupted scan; its counters include the earlier run.");
            if (truncated)
                notes.Add("Enumeration stopped at the per-scan bound of " + FullScanWalker.MaxFiles + " files; coverage is partial.");
            coverage.Notes = notes.Take(12).ToArray();

            // ---- Terminal accounting ----
            bool cancelled = ct.IsCancellationRequested;
            SyncCoverageCounters(coverage, scanned, filesPartiallyScanned, filesInaccessible,
                filesUnsupported, filesChanged, streamsDiscovered, streamsScanned, streamsSuspicious,
                detections.Count);
            coverage.ScanErrors = filesErrored + dirsInaccessibleTotal;
            coverage.ThreatsDetected = detections.Count;
            coverage.ThreatsQuarantined = 0;
            coverage.FinalStatus = ScanFinalStatus.Compute(mode, cancelled, detections.Count, 0,
                verificationRequired, truncated, filesPartiallyScanned, filesInaccessible,
                dirsInaccessibleTotal, applied.Count > 0 || filesExcluded > 0);

            // Terminal-state rule (P1-010 + smoke-gate constraint): plain
            // "completed" ONLY when coverage was complete — no errored
            // files, no inaccessible directories, no partial files, no
            // truncation. DETECTIONS DO NOT downgrade the state: a
            // fully-covered scan that found threats still completed.
            bool fullCoverage = filesErrored == 0 && dirsInaccessibleTotal == 0 && filesPartiallyScanned == 0 && !truncated;
            string terminalState = cancelled ? "cancelled" : (fullCoverage ? "completed" : "completed-with-errors");
            string counts = scanned + " scanned, " + detections.Count + " detection(s), " +
                filesErrored + " errored, " + dirsInaccessibleTotal + " inaccessible director(ies), " +
                filesExcluded + " excluded, " + filesPartiallyScanned + " partially scanned, " +
                streamsScanned + "/" + streamsDiscovered + " alternate stream(s) scanned, " +
                filesChanged + " changed during scan";
            SetStatus(delegate (ScanStatusResult s)
            {
                s.State = terminalState;
                s.FinishedAtUtc = DateTimeOffset.UtcNow;
                s.CurrentPath = "";
                s.Detections = detections.ToArray();
                s.FilesScanned = scanned;
                s.FilesErrored = (int)filesErrored;
                s.DirectoriesInaccessible = (int)Math.Min(dirsInaccessibleTotal, int.MaxValue);
                s.FilesExcluded = (int)filesExcluded;
                s.FilesPartiallyScanned = (int)filesPartiallyScanned;
                s.Coverage = coverage;
                s.Message = cancelled ? "Scan cancelled by request. " + counts + ". Final status: " + coverage.FinalStatus + "." :
                    (fullCoverage
                        ? "Scan completed. " + detections.Count + " detection(s). " + counts + ". Final status: " + coverage.FinalStatus + "."
                        : "Scan completed with errors. " + counts + ". Final status: " + coverage.FinalStatus + ".");
            });
            _log.Append("scan", "Scan " + terminalState + " (" + mode + "): " + counts + ". Final status: " + coverage.FinalStatus + ".");

            if (cancelled)
            {
                // An interrupted scan stays resumable (§9).
                SaveCheckpoint(mode, roots, processed, scanList.Count, startedAt,
                    scanned, filesErrored, filesExcluded, filesPartiallyScanned,
                    detections, CloneCoverage(coverage));
            }
            else
            {
                DeleteCheckpoint();
            }
        }
        catch (Exception ex)
        {
            try
            {
                SyncCoverageCounters(coverage, scanned, filesPartiallyScanned, filesInaccessible,
                    filesUnsupported, filesChanged, streamsDiscovered, streamsScanned, streamsSuspicious,
                    detections.Count);
                coverage.FinalStatus = ScanFinalStatus.Compute(mode, false, detections.Count, 0,
                    verificationRequired, true, filesPartiallyScanned, filesInaccessible, 0, false);
                SaveCheckpoint(mode, roots, processed, 0, startedAt,
                    scanned, filesErrored, filesExcluded, filesPartiallyScanned,
                    detections, CloneCoverage(coverage));
            }
            catch (Exception) { /* checkpoint is best-effort; the failure state below is authoritative */ }
            SetStatus(delegate (ScanStatusResult s)
            {
                s.State = "failed";
                s.FinishedAtUtc = DateTimeOffset.UtcNow;
                s.Message = "Scan failed: " + ex.Message;
                s.Coverage = coverage;
            });
            _log.Append("scan", "Scan failed: " + ex.Message);
        }
    }

    // ---- Streams (§5) ----

    private void ScanStreams(string file, CancellationToken ct, Dictionary<string, bool> ntfsCache,
        List<DetectionDto> detections, ref long streamsDiscovered, ref long streamsScanned, ref long streamsSuspicious)
    {
        string volumeRoot = Path.GetPathRoot(file) ?? "";
        if (!ntfsCache.TryGetValue(volumeRoot, out bool isNtfs))
        {
            isNtfs = AlternateDataStreams.IsNtfsVolume(file);
            ntfsCache[volumeRoot] = isNtfs;
        }
        if (!isNtfs) return;

        foreach (AlternateStreamInfo stream in AlternateDataStreams.Enumerate(file))
        {
            if (ct.IsCancellationRequested) return;
            streamsDiscovered++;
            string streamPath = AlternateDataStreams.StreamPath(file, stream.Name);
            EngineBridge.FileVerdict sv;
            try { sv = _engine.ScanFile(LongPath.ForApi(streamPath), ct); }
            catch (Exception) { continue; } // discovered but unreadable: not counted as scanned
            if (sv.Verdict == "error" || sv.Verdict == "timeout" || sv.Verdict == "cancelled")
                continue; // discovered, not scanned — the counters say so
            streamsScanned++;
            bool suspicious = false;
            if (sv.Verdict == "malicious" || sv.Verdict == "suspicious" || sv.Verdict == "pua")
            {
                var d = BuildDetection(sv, streamPath, null);
                d.Detail = "Alternate data stream '" + stream.Name + "' of " + file + ". " + d.Detail;
                detections.Add(d);
                suspicious = true;
            }
            else if (!AlternateDataStreams.HostIsExecutable(file) &&
                     AlternateDataStreams.StreamStartsWithMz(file, stream.Name))
            {
                // Executable content hidden in a stream on a non-executable
                // host: a suspicion indicator (§5), classified suspicious —
                // never "malware" on this evidence alone.
                detections.Add(new DetectionDto
                {
                    Name = "Suspicious alternate data stream (executable content)",
                    Path = streamPath,
                    Severity = "medium",
                    Detail = "Stream '" + stream.Name + "' on the non-executable file " + file +
                        " begins with an executable (MZ) header. Flagged for review; not treated as confirmed malware.",
                    DetectedAtUtc = DateTimeOffset.UtcNow,
                    Sha256 = TryHashFile(LongPath.ForApi(streamPath)),
                    Classification = "suspicious",
                    Confidence = 0.5
                });
                suspicious = true;
            }
            if (suspicious) streamsSuspicious++;
        }
    }

    // ---- Helpers ----

    private DetectionDto BuildDetection(EngineBridge.FileVerdict verdict, string path, string? areaLabel)
    {
        var d = new DetectionDto
        {
            Name = verdict.Name.Length > 0 ? verdict.Name : "Unnamed detection",
            Path = path,
            Severity = verdict.Severity.Length > 0 ? verdict.Severity : "high",
            Detail = verdict.Detail,
            DetectedAtUtc = DateTimeOffset.UtcNow,
            // Hash the detected file at detection time
            // (streaming — never a whole-file load).
            Sha256 = TryHashFile(LongPath.ForApi(path)),
            // Phase 2 confidence (0..1) when the engine
            // reports it; the legacy heuristic score is the
            // fallback for older engines.
            Confidence = verdict.Confidence ?? verdict.Score,
            Classification = verdict.Classification.Length > 0 ? verdict.Classification
                : verdict.Verdict == "malicious" ? "malware"
                : verdict.Verdict == "pua" ? "pua"
                : "suspicious"
        };
        if (areaLabel != null) d.Detail = "[" + areaLabel + "] " + d.Detail;
        _log.Append("detection", d.Name + " detected.", path);
        return d;
    }

    private static bool IsUnsupportedPartial(string detail) =>
        detail.IndexOf("entries_not_enumerated", StringComparison.OrdinalIgnoreCase) >= 0 ||
        detail.IndexOf("unsupported", StringComparison.OrdinalIgnoreCase) >= 0;

    private static string SafeDriveFormat(string path)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(path));
            return string.IsNullOrEmpty(root) ? "" : new DriveInfo(root).DriveFormat ?? "";
        }
        catch (Exception) { return ""; }
    }

    private void LogWalkSkip(string path, string reason)
    {
        // Reparse skips are numerous on a real Windows tree (every junction);
        // they are counted in coverage, not logged one by one.
        if (reason == "reparse-directory" || reason == "system-exclusion") return;
        _log.Append("scan", "Directory inaccessible (" + reason + "); subtree skipped.", path);
    }

    private static (bool Ok, long Length, DateTime MtimeUtc) StatFile(string path)
    {
        try
        {
            var fi = new FileInfo(LongPath.ForApi(path));
            return (true, fi.Length, fi.LastWriteTimeUtc);
        }
        catch (Exception) { return (false, 0, default); }
    }

    private static void SyncCoverageCounters(ScanCoverageDto coverage, long scanned, long partial,
        long inaccessible, long unsupported, long changed, long streamsDiscovered, long streamsScanned,
        long streamsSuspicious, int threats)
    {
        coverage.FilesFullyAnalyzed = scanned;
        coverage.FilesPartiallyAnalyzed = partial;
        coverage.FilesInaccessible = inaccessible;
        coverage.FilesUnsupported = unsupported;
        coverage.FilesChangedDuringScan = changed;
        coverage.StreamsDiscovered = streamsDiscovered;
        coverage.StreamsScanned = streamsScanned;
        coverage.StreamsSuspicious = streamsSuspicious;
        coverage.ThreatsDetected = threats;
    }

    private static string? TryHashFile(string file)
    {
        try { return QuarantineStore.HashFileStreaming(file); }
        catch (Exception) { return null; }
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
        lock (_lock)
        {
            update(_status);
            // v0.9.2: keep the measured scan rate honest on every
            // status change. While running, feed the tracker the real
            // cumulative count and publish the rate and the derived
            // estimate (both null while they cannot be computed yet);
            // in any other state the fields are cleared, so a finished
            // scan never shows a stale rate.
            if (_status.State == "running")
            {
                _rateTracker.AddSample(DateTimeOffset.UtcNow, _status.FilesScanned);
                double? rate = _rateTracker.TryGetRate(out double measured) ? measured : null;
                _status.ScanRateFilesPerSecond = rate;
                _status.ScanEtaSeconds = ScanRateTracker.EstimateRemainingSeconds(rate, _status.FilesScanned, _status.FilesTotal);
            }
            else
            {
                _status.ScanRateFilesPerSecond = null;
                _status.ScanEtaSeconds = null;
            }
        }
    }

    private static ScanStatusResult Clone(ScanStatusResult s) => new ScanStatusResult
    {
        State = s.State, Mode = s.Mode, FilesScanned = s.FilesScanned, FilesTotal = s.FilesTotal,
        ScanRateFilesPerSecond = s.ScanRateFilesPerSecond, ScanEtaSeconds = s.ScanEtaSeconds,
        CurrentPath = s.CurrentPath, StartedAtUtc = s.StartedAtUtc, FinishedAtUtc = s.FinishedAtUtc,
        Message = s.Message, Detections = s.Detections,
        FilesErrored = s.FilesErrored, DirectoriesInaccessible = s.DirectoriesInaccessible,
        FilesExcluded = s.FilesExcluded, FilesPartiallyScanned = s.FilesPartiallyScanned,
        Coverage = s.Coverage == null ? null : CloneCoverage(s.Coverage),
        InterruptedScanAvailable = s.InterruptedScanAvailable,
        InterruptedScanDetail = s.InterruptedScanDetail,
        InterruptedScanMode = s.InterruptedScanMode
    };

    internal static ScanCoverageDto CloneCoverage(ScanCoverageDto c) => new ScanCoverageDto
    {
        VolumesDiscovered = c.VolumesDiscovered,
        VolumesScanned = c.VolumesScanned,
        Volumes = c.Volumes.Select(v => new ScanVolumeCoverageDto
        {
            Root = v.Root, Label = v.Label, Format = v.Format, Scanned = v.Scanned,
            SkipReason = v.SkipReason, FilesDiscovered = v.FilesDiscovered,
            FilesFullyAnalyzed = v.FilesFullyAnalyzed, FilesInaccessible = v.FilesInaccessible,
            DirectoriesInaccessible = v.DirectoriesInaccessible
        }).ToArray(),
        DirectoriesDiscovered = c.DirectoriesDiscovered,
        DirectoriesScanned = c.DirectoriesScanned,
        DirectoriesInaccessible = c.DirectoriesInaccessible,
        DirectoriesSkippedReparse = c.DirectoriesSkippedReparse,
        FilesDiscovered = c.FilesDiscovered,
        FilesFullyAnalyzed = c.FilesFullyAnalyzed,
        FilesPartiallyAnalyzed = c.FilesPartiallyAnalyzed,
        FilesInaccessible = c.FilesInaccessible,
        FilesUnsupported = c.FilesUnsupported,
        FilesSkipped = c.FilesSkipped,
        FilesChangedDuringScan = c.FilesChangedDuringScan,
        ScanErrors = c.ScanErrors,
        ThreatsDetected = c.ThreatsDetected,
        ThreatsQuarantined = c.ThreatsQuarantined,
        StreamsDiscovered = c.StreamsDiscovered,
        StreamsScanned = c.StreamsScanned,
        StreamsSuspicious = c.StreamsSuspicious,
        QuarantineItemsIntegrityChecked = c.QuarantineItemsIntegrityChecked,
        QuarantineIntegrityFailures = c.QuarantineIntegrityFailures,
        ExclusionsApplied = c.ExclusionsApplied,
        Notes = c.Notes,
        SystemAreas = c.SystemAreas == null ? null : new SystemAreasCoverageDto
        {
            ServicesExamined = c.SystemAreas.ServicesExamined,
            DriversExamined = c.SystemAreas.DriversExamined,
            ScheduledTasksExamined = c.SystemAreas.ScheduledTasksExamined,
            StartupEntriesExamined = c.SystemAreas.StartupEntriesExamined,
            BootFilesPresent = c.SystemAreas.BootFilesPresent,
            EfiStatus = c.SystemAreas.EfiStatus,
            Findings = c.SystemAreas.Findings,
            SecurityFindings = c.SystemAreas.SecurityFindings
        },
        FinalStatus = c.FinalStatus,
        Resumed = c.Resumed,
        EnumerationTruncated = c.EnumerationTruncated
    };

    // ---- Checkpoint / resume (§9) ----
    //
    // A scan that ends cancelled or failed leaves a checkpoint: mode, roots,
    // position, counters, detections and the coverage snapshot. scan.start
    // with resume=true for the same mode re-enumerates the same roots (the
    // walker is deterministic: per-root sorted order) and skips the
    // already-processed prefix. The checkpoint is deleted when a scan
    // reaches a non-interrupted terminal state.

    private sealed class ScanCheckpoint
    {
        public string Mode { get; set; } = "";
        public string[] Roots { get; set; } = Array.Empty<string>();
        public int NextIndex { get; set; }
        public int FilesTotal { get; set; }
        public DateTimeOffset StartedAtUtc { get; set; }
        public long Scanned { get; set; }
        public long Errored { get; set; }
        public long Excluded { get; set; }
        public long Partial { get; set; }
        public DetectionDto[] Detections { get; set; } = Array.Empty<DetectionDto>();
        public ScanCoverageDto? Coverage { get; set; }
    }

    private string CheckpointPath => Path.Combine(_state.DataDirectory, "scan-checkpoint.json");

    private void SaveCheckpoint(string mode, string[] roots, int nextIndex, int filesTotal,
        DateTimeOffset startedAt, long scanned, long errored, long excluded, long partial,
        List<DetectionDto> detections, ScanCoverageDto coverage)
    {
        try
        {
            var cp = new ScanCheckpoint
            {
                Mode = mode, Roots = roots, NextIndex = nextIndex, FilesTotal = filesTotal,
                StartedAtUtc = startedAt, Scanned = scanned, Errored = errored,
                Excluded = excluded, Partial = partial,
                Detections = detections.ToArray(), Coverage = coverage
            };
            string tmp = CheckpointPath + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(cp, JsonOptions.Default));
            File.Move(tmp, CheckpointPath, true);
        }
        catch (Exception) { /* best-effort: a lost checkpoint only loses resumability */ }
    }

    private ScanCheckpoint? TryLoadCheckpoint()
    {
        try
        {
            if (!File.Exists(CheckpointPath)) return null;
            return JsonSerializer.Deserialize<ScanCheckpoint>(File.ReadAllText(CheckpointPath), JsonOptions.Default);
        }
        catch (Exception) { return null; }
    }

    private void DeleteCheckpoint()
    {
        try { if (File.Exists(CheckpointPath)) File.Delete(CheckpointPath); } catch (Exception) { }
    }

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

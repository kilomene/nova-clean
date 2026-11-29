using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>One ready removable volume, as the provider sees it.</summary>
public sealed class RemovableVolumeInfo
{
    public string Root { get; set; } = "";
    public string Label { get; set; } = "";
    public long TotalBytes { get; set; }
}

/// <summary>Source of removable volumes. Injectable so the monitor's
/// arrival/removal logic is testable without physical USB hardware.</summary>
public interface IRemovableVolumeProvider
{
    RemovableVolumeInfo[] GetReadyVolumes();
}

/// <summary>The real provider: DriveInfo volumes of type Removable that are ready.</summary>
public sealed class DriveInfoRemovableProvider : IRemovableVolumeProvider
{
    public RemovableVolumeInfo[] GetReadyVolumes()
    {
        var volumes = new List<RemovableVolumeInfo>();
        try
        {
            foreach (DriveInfo d in DriveInfo.GetDrives())
            {
                try
                {
                    if (d.DriveType != DriveType.Removable || !d.IsReady) continue;
                    volumes.Add(new RemovableVolumeInfo
                    {
                        Root = d.RootDirectory.FullName,
                        Label = d.VolumeLabel ?? "",
                        TotalBytes = d.TotalSize
                    });
                }
                catch (Exception) { /* a volume vanishing mid-enumeration is not an error */ }
            }
        }
        catch (Exception) { }
        return volumes.ToArray();
    }
}

/// <summary>
/// Autorun artefact inspection (Phase 4 §3). Parses an autorun.inf and
/// reports every directive that would make Windows (or a shell) launch
/// something: open=, shellexecute=, and shell\&lt;verb&gt;\command= entries.
/// A label/icon-only autorun.inf is benign metadata. The inspection never
/// executes or follows anything it finds.
/// </summary>
public static class AutorunInspector
{
    public sealed class Finding
    {
        public string Directive { get; set; } = "";
        public string Target { get; set; } = "";
        public bool Suspicious { get; set; }
    }

    /// <summary>Inspects the autorun.inf at a volume root, if one exists.</summary>
    public static (bool Present, Finding[] Findings) InspectVolume(string volumeRoot)
    {
        string path = Path.Combine(volumeRoot, "autorun.inf");
        try
        {
            if (!File.Exists(path)) return (false, Array.Empty<Finding>());
            // Bounded read: an autorun.inf is a few hundred bytes; anything
            // past 64 KB is not inspected further (and is itself notable).
            string content;
            using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite))
            {
                byte[] buffer = new byte[Math.Min(64 * 1024, Math.Max(0, fs.Length))];
                int read = 0;
                while (read < buffer.Length)
                {
                    int n = fs.Read(buffer, read, buffer.Length - read);
                    if (n <= 0) break;
                    read += n;
                }
                content = System.Text.Encoding.Unicode.GetString(buffer, 0, read);
                if (!content.Contains('='))
                    content = System.Text.Encoding.Default.GetString(buffer, 0, read);
            }
            return (true, InspectContent(content));
        }
        catch (Exception)
        {
            return (true, new[] { new Finding { Directive = "(unreadable)", Target = "", Suspicious = true } });
        }
    }

    /// <summary>Pure parse of autorun.inf content (unit-testable).</summary>
    public static Finding[] InspectContent(string content)
    {
        var findings = new List<Finding>();
        bool inAutorun = false;
        foreach (string raw in content.Split('\n'))
        {
            string line = raw.Trim();
            if (line.Length == 0 || line.StartsWith(";") || line.StartsWith("#")) continue;
            if (line.StartsWith("["))
            {
                inAutorun = line.Equals("[autorun]", StringComparison.OrdinalIgnoreCase);
                continue;
            }
            int eq = line.IndexOf('=');
            if (eq <= 0) continue;
            string key = line.Substring(0, eq).Trim().ToLowerInvariant();
            string value = line.Substring(eq + 1).Trim();
            bool launch = key == "open" || key == "shellexecute"
                || (key.StartsWith("shell\\") && key.EndsWith("\\command"))
                || key == "shell" ;
            if (launch)
            {
                findings.Add(new Finding { Directive = key, Target = value, Suspicious = true });
            }
            else if (inAutorun && (key == "label" || key == "icon" || key == "action"))
            {
                findings.Add(new Finding { Directive = key, Target = value, Suspicious = false });
            }
        }
        return findings.ToArray();
    }
}

/// <summary>
/// Phase 4 §3: removable-media protection. Polls the volume provider
/// every 5 seconds; a newly appeared ready removable volume is an
/// ARRIVAL: it is logged, its autorun artefacts are inspected, and —
/// when the owner's scan-on-connect policy is on — a scan of the volume
/// root is requested through the normal ScanManager path. Coverage is
/// recorded per arrival. A removal is logged. Nothing on the media is
/// modified by monitoring: the only write operation in this class is
/// IMMUNIZATION, and only when the owner explicitly invokes it.
///
/// HONEST LIMITS: user-mode polling can miss a device that is inserted
/// and removed between polls; scan-on-connect scans files, it does not
/// (and cannot, in user mode) block writes to the media; immunization
/// (a directory named autorun.inf) defeats the classic autorun.inf file
/// mechanism only — it does not prevent every possible infection.
/// </summary>
public sealed class RemovableMediaMonitor : IDisposable
{
    private const int PollMilliseconds = 5000;
    private const int MaxScanRecords = 50;

    private readonly IRemovableVolumeProvider _provider;
    private readonly EventLog _log;
    private readonly object _lock = new object();
    private readonly HashSet<string> _knownRoots = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    private readonly List<RemovableScanDto> _scans = new List<RemovableScanDto>();
    private Timer? _timer;
    private bool _running;
    private bool _baselineTaken;

    /// <summary>Arrival handler: (volume, autorun findings) → scan outcome text.
    /// Wired by ServiceCore to the ScanManager; returns e.g. "scan started"
    /// or a deferred reason. May be null (arrivals are then only inspected).</summary>
    public Func<RemovableVolumeInfo, AutorunInspector.Finding[], string>? OnArrivalScan { get; set; }

    /// <summary>Reads the owner's scan-on-connect policy live. Set by ServiceCore.</summary>
    public Func<bool>? ScanOnConnectEnabled { get; set; }

    public RemovableMediaMonitor(IRemovableVolumeProvider provider, EventLog log)
    {
        _provider = provider;
        _log = log;
    }

    public bool Running => _running;

    public RemovableVolumeDto[] CurrentVolumes()
    {
        return _provider.GetReadyVolumes().Select(v =>
        {
            var (present, findings) = AutorunInspector.InspectVolume(v.Root);
            return new RemovableVolumeDto
            {
                Root = v.Root,
                Label = v.Label,
                TotalBytes = v.TotalBytes,
                AutorunPresent = present,
                AutorunSuspicious = findings.Any(f => f.Suspicious)
            };
        }).ToArray();
    }

    public RemovableScanDto[] ScanRecords
    {
        get { lock (_lock) { return _scans.ToArray(); } }
    }

    public void Start()
    {
        lock (_lock)
        {
            if (_running) return;
            _running = true;
            _baselineTaken = false;
        }
        _timer = new Timer(_ => Poll(), null, 1000, PollMilliseconds);
    }

    public void Stop()
    {
        _running = false;
        try { _timer?.Dispose(); } catch (Exception) { }
        _timer = null;
    }

    /// <summary>Test seam: one poll cycle, driven manually by tests
    /// (the production timer calls the same path).</summary>
    internal void PollOnce() => Poll();

    private void Poll()
    {
        if (!_running) return;
        RemovableVolumeInfo[] volumes;
        try { volumes = _provider.GetReadyVolumes(); }
        catch (Exception) { return; }
        var currentRoots = new HashSet<string>(volumes.Select(v => NormalizeRoot(v.Root)), StringComparer.OrdinalIgnoreCase);
        List<RemovableVolumeInfo> arrivals;
        List<string> removals;
        lock (_lock)
        {
            if (!_baselineTaken)
            {
                // First poll after start establishes the baseline: volumes
                // already connected are NOT arrivals (they were not
                // "newly connected" under our watch) — but they are listed.
                _knownRoots.UnionWith(currentRoots);
                _baselineTaken = true;
                return;
            }
            arrivals = volumes.Where(v => !_knownRoots.Contains(NormalizeRoot(v.Root))).ToList();
            removals = _knownRoots.Where(r => !currentRoots.Contains(r)).ToList();
            _knownRoots.Clear();
            _knownRoots.UnionWith(currentRoots);
        }
        foreach (string root in removals)
            _log.Append("monitor", "Removable volume removed: " + root + ".");
        foreach (var volume in arrivals)
            HandleArrival(volume);
    }

    private void HandleArrival(RemovableVolumeInfo volume)
    {
        var (present, findings) = AutorunInspector.InspectVolume(volume.Root);
        var record = new RemovableScanDto
        {
            Root = volume.Root,
            ArrivedAtUtc = DateTimeOffset.UtcNow,
            AutorunFindings = findings.Select(f =>
                (f.Suspicious ? "SUSPICIOUS " : "") + f.Directive + "=" + f.Target).ToArray(),
            ScanState = "not-requested",
            ScanMessage = ""
        };
        string autorunNote = !present
            ? "no autorun.inf present"
            : findings.Any(f => f.Suspicious)
                ? "autorun.inf contains LAUNCH directives: " + string.Join("; ", record.AutorunFindings)
                : "autorun.inf present (metadata only, no launch directives)";
        _log.Append("monitor", "Removable volume connected: " + volume.Root +
            (volume.Label.Length > 0 ? " (" + volume.Label + ")" : "") + " — autorun inspection: " + autorunNote + ".");

        bool scanOn = ScanOnConnectEnabled?.Invoke() ?? false;
        if (!scanOn)
        {
            record.ScanState = "policy-off";
            record.ScanMessage = "Scan-on-connect is off (owner policy); the volume was inspected for autorun artefacts only.";
        }
        else if (OnArrivalScan == null)
        {
            record.ScanState = "unavailable";
            record.ScanMessage = "No scan path is wired; the volume was inspected for autorun artefacts only.";
        }
        else
        {
            try
            {
                record.ScanMessage = OnArrivalScan(volume, findings);
                record.ScanState = record.ScanMessage.StartsWith("scan started", StringComparison.OrdinalIgnoreCase)
                    ? "started" : "deferred";
            }
            catch (Exception ex)
            {
                record.ScanState = "failed";
                record.ScanMessage = "Scan-on-connect failed: " + ex.Message;
            }
        }
        _log.Append("monitor", "Removable volume " + volume.Root + " scan-on-connect: " +
            record.ScanState + " — " + record.ScanMessage);
        lock (_lock)
        {
            _scans.Add(record);
            if (_scans.Count > MaxScanRecords) _scans.RemoveRange(0, _scans.Count - MaxScanRecords);
        }
    }

    /// <summary>
    /// USB immunization, owner-invoked ONLY (privileged IPC): creates a
    /// DIRECTORY named autorun.inf at the volume root, which prevents a
    /// classic autorun.inf FILE from being created there. Refuses when:
    /// the root is not a currently connected removable volume; an
    /// autorun.inf file already exists (NOVA Clean will not delete files
    /// from removable media on its own authority — the owner can scan or
    /// remove it and retry). Honest scope: this defeats the classic
    /// autorun.inf mechanism only.
    /// </summary>
    public UsbImmunizeResult Immunize(string root)
    {
        string normalized = NormalizeRoot(root ?? "");
        var volume = _provider.GetReadyVolumes().FirstOrDefault(v =>
            string.Equals(NormalizeRoot(v.Root), normalized, StringComparison.OrdinalIgnoreCase));
        if (volume == null)
            return new UsbImmunizeResult { Ok = false, Root = root ?? "", Message = "That root is not a currently connected, ready removable volume. Nothing was modified." };
        string autorunPath = Path.Combine(volume.Root, "autorun.inf");
        try
        {
            if (File.Exists(autorunPath))
                return new UsbImmunizeResult { Ok = false, Root = volume.Root, Message = "An autorun.inf FILE already exists on this volume. NOVA Clean does not delete files from removable media without a separate owner decision — scan the volume, remove the file yourself if it is unwanted, then immunize again. Nothing was modified." };
            if (Directory.Exists(autorunPath))
                return new UsbImmunizeResult { Ok = true, Root = volume.Root, Message = "Already immunized: an autorun.inf directory already exists at the volume root." };
            Directory.CreateDirectory(autorunPath);
            try
            {
                var di = new DirectoryInfo(autorunPath);
                di.Attributes |= FileAttributes.ReadOnly | FileAttributes.Hidden;
            }
            catch (Exception) { /* attributes are a nicety; the directory itself is the protection */ }
            _log.Append("monitor", "Removable volume immunized by owner request: created autorun.inf directory at " + volume.Root + ".");
            return new UsbImmunizeResult { Ok = true, Root = volume.Root, Message = "Immunized: an autorun.inf directory now occupies the volume root, so a classic autorun.inf file cannot be created there. This defeats the classic autorun mechanism only — it does not prevent every possible infection, and files on the media should still be scanned." };
        }
        catch (Exception ex)
        {
            return new UsbImmunizeResult { Ok = false, Root = volume.Root, Message = "Immunization failed: " + ex.Message + ". Nothing was modified beyond this attempt." };
        }
    }

    internal static string NormalizeRoot(string root)
    {
        string full;
        try { full = Path.GetFullPath(root); }
        catch (Exception) { full = root; }
        return full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar) + Path.DirectorySeparatorChar;
    }

    public void Dispose() { Stop(); }
}

using System.Diagnostics;
using System.Runtime.InteropServices;

namespace NovaClean.Service;

/// <summary>One observed process start (metadata only — no memory is read).</summary>
public sealed class ObservedProcessStart
{
    public int Pid { get; set; }
    public string Name { get; set; } = "";
    public string? ExePath { get; set; }
    public DateTimeOffset StartedAtUtc { get; set; }
}

/// <summary>
/// Phase 4 §1: the EXECUTION layer of the layered monitor. FileSystemWatcher
/// cannot see a program start; this layer polls the process list every
/// 2 seconds and reports processes whose (pid, start-time) pair was not in
/// the previous snapshot — including pid reuse, where the same pid with a
/// new start time is a new process. For each new process the executable
/// path is captured (when the OS discloses it) so the service can scan the
/// executable on sight and the ransomware guard can observe sabotage-tool
/// starts and attribute incidents.
///
/// HONEST LIMIT: this is user-mode OBSERVATION of process starts. It
/// cannot block a process from starting, and a process that starts and
/// exits inside one poll interval may be missed — the reconciliation
/// sweeps and on-sight file scanning are the compensating layers, and no
/// UI string claims pre-execution blocking.
/// </summary>
public sealed class ProcessWatch : IDisposable
{
    private const int PollMilliseconds = 2000;
    private const int RecentCapacity = 256;

    private readonly object _lock = new object();
    private Dictionary<int, DateTime> _snapshot = new Dictionary<int, DateTime>();
    private readonly List<ObservedProcessStart> _recent = new List<ObservedProcessStart>();
    private Timer? _timer;
    private bool _running;

    /// <summary>Invoked for every newly observed process start. Set by ServiceCore.</summary>
    public Action<ObservedProcessStart>? OnProcessStart { get; set; }

    public bool Running => _running;

    public void Start()
    {
        lock (_lock)
        {
            if (_running) return;
            _snapshot = Snapshot();
            _running = true;
        }
        _timer = new Timer(_ => Poll(), null, PollMilliseconds, PollMilliseconds);
    }

    public void Stop()
    {
        _running = false;
        try { _timer?.Dispose(); } catch (Exception) { }
        _timer = null;
    }

    /// <summary>Processes observed starting within <paramref name="window"/> (newest last).</summary>
    public IReadOnlyList<ObservedProcessStart> RecentStarts(TimeSpan window)
    {
        DateTimeOffset cutoff = DateTimeOffset.UtcNow - window;
        lock (_lock)
        {
            return _recent.Where(p => p.StartedAtUtc >= cutoff).ToArray();
        }
    }

    private void Poll()
    {
        if (!_running) return;
        Dictionary<int, DateTime> current;
        try { current = Snapshot(); }
        catch (Exception) { return; }
        List<int> fresh;
        lock (_lock)
        {
            fresh = DiffNew(_snapshot, current);
            _snapshot = current;
        }
        foreach (int pid in fresh)
        {
            var info = Describe(pid, current[pid]);
            if (info == null) continue; // already exited — nothing honest to report
            lock (_lock)
            {
                _recent.Add(info);
                if (_recent.Count > RecentCapacity) _recent.RemoveRange(0, _recent.Count - RecentCapacity);
            }
            try { OnProcessStart?.Invoke(info); }
            catch (Exception) { /* a handler fault must not kill the watch */ }
        }
    }

    /// <summary>
    /// The pure diff: pids present in <paramref name="current"/> whose
    /// start time differs from (or is absent in) <paramref name="previous"/>
    /// are new processes. A reused pid (same pid, later start time) counts.
    /// </summary>
    internal static List<int> DiffNew(Dictionary<int, DateTime> previous, Dictionary<int, DateTime> current)
    {
        var fresh = new List<int>();
        foreach (var pair in current)
        {
            if (!previous.TryGetValue(pair.Key, out var before) || before != pair.Value)
                fresh.Add(pair.Key);
        }
        return fresh;
    }

    private static Dictionary<int, DateTime> Snapshot()
    {
        var map = new Dictionary<int, DateTime>();
        foreach (Process p in Process.GetProcesses())
        {
            using (p)
            {
                try { map[p.Id] = p.StartTime.ToUniversalTime(); }
                catch (Exception) { /* exited mid-enumeration */ }
            }
        }
        return map;
    }

    private static ObservedProcessStart? Describe(int pid, DateTime startUtc)
    {
        try
        {
            using var p = Process.GetProcessById(pid);
            string? path = null;
            try { path = p.MainModule?.FileName; } catch (Exception) { path = null; }
            return new ObservedProcessStart
            {
                Pid = pid,
                Name = SafeName(p),
                ExePath = path,
                StartedAtUtc = new DateTimeOffset(DateTime.SpecifyKind(startUtc, DateTimeKind.Utc))
            };
        }
        catch (Exception) { return null; }
    }

    private static string SafeName(Process p)
    {
        try { return p.ProcessName ?? ""; } catch (Exception) { return ""; }
    }

    public void Dispose() { Stop(); }
}

/// <summary>
/// Process SUSPENSION for ransomware containment (NtSuspendProcess).
/// Suspension freezes a process reversibly — it is not termination, it
/// destroys nothing, and an administrator can resume or kill the process
/// at any time. Used only by the guard's containment path, only for an
/// attributed process, and every outcome is recorded on the incident.
/// </summary>
public static class ProcessSuspender
{
    private const uint ProcessSuspendResume = 0x0800;

    [DllImport("ntdll.dll")]
    private static extern int NtSuspendProcess(IntPtr processHandle);

    [DllImport("kernel32.dll", SetLastError = true)]
    private static extern IntPtr OpenProcess(uint desiredAccess, bool inheritHandle, int processId);

    [DllImport("kernel32.dll")]
    private static extern bool CloseHandle(IntPtr handle);

    /// <summary>Attempts to suspend <paramref name="pid"/>; returns a human-readable outcome (never throws).</summary>
    public static string TrySuspend(int pid)
    {
        IntPtr handle = OpenProcess(ProcessSuspendResume, false, pid);
        if (handle == IntPtr.Zero)
            return "could not be suspended (OpenProcess failed, Win32 error " + Marshal.GetLastWin32Error() + ")";
        try
        {
            int status = NtSuspendProcess(handle);
            return status == 0
                ? "was SUSPENDED by the ransomware guard (reversible; an administrator can resume or kill it)"
                : "could not be suspended (NtSuspendProcess NTSTATUS 0x" + status.ToString("X8") + ")";
        }
        finally { CloseHandle(handle); }
    }
}

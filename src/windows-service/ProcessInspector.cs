using System.Diagnostics;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 3 §6: the SEPARATE, clearly labelled process inspection. It reads
/// process METADATA only — executable paths, on-disk hashes of those
/// executables, loaded-module lists and observable indicators (executable
/// in temp/Downloads, executable deleted from disk while running, module
/// loaded from temp). It never reads process memory, never injects, and
/// its results are never merged into Full Scan disk coverage: the disk
/// scanner makes no claim about memory, and this inspection makes no
/// claim about the disk.
///
/// Start-or-get: process.inspect {start:true} kicks an inspection on a
/// background task when none is running and returns the current state
/// immediately, so the serialized IPC dispatch is never blocked by a
/// machine-wide process walk.
/// </summary>
public sealed class ProcessInspector
{
    public const int MaxProcesses = 512;
    private const int MaxModulesListed = 64;

    private readonly object _lock = new object();
    private ProcessInspectionResult _last = new ProcessInspectionResult
    {
        State = "never-run",
        Message = "No process inspection has run yet."
    };
    private bool _running;
    private readonly Dictionary<string, string?> _hashCache = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);

    public ProcessInspectionResult GetOrStart(bool start)
    {
        lock (_lock)
        {
            if (start && !_running)
            {
                _running = true;
                _last = new ProcessInspectionResult
                {
                    State = "running",
                    StartedAtUtc = DateTimeOffset.UtcNow,
                    Message = "Process inspection running."
                };
                Task.Run(RunInspection);
            }
            return Clone(_last);
        }
    }

    private void RunInspection()
    {
        var processes = new List<ProcessInfoDto>();
        int inaccessible = 0;
        bool truncated = false;
        try
        {
            Process[] all = Process.GetProcesses();
            if (all.Length > MaxProcesses) truncated = true;
            foreach (Process p in all.Take(MaxProcesses))
            {
                using (p)
                {
                    var info = new ProcessInfoDto { Id = p.Id, Name = SafeName(p) };
                    string? path = null;
                    try { path = p.MainModule?.FileName; }
                    catch (Exception) { path = null; }
                    if (string.IsNullOrEmpty(path))
                    {
                        inaccessible++;
                        info.ExecutablePath = null;
                        processes.Add(info);
                        continue;
                    }
                    info.ExecutablePath = path;
                    info.Sha256 = HashCached(path);

                    var flags = new List<string>();
                    if (!SafeExists(path)) flags.Add("executable-missing-from-disk");
                    if (IsUnder(path, Path.GetTempPath())) flags.Add("executable-in-temp");
                    else if (Path.GetFileName(Path.GetDirectoryName(path) ?? "")
                        .Equals("Downloads", StringComparison.OrdinalIgnoreCase)) flags.Add("executable-in-downloads");

                    try
                    {
                        ProcessModuleCollection modules = p.Modules;
                        info.ModulesReadable = true;
                        info.ModuleCount = modules.Count;
                        int listed = 0;
                        foreach (ProcessModule m in modules)
                        {
                            if (listed++ > MaxModulesListed) break;
                            string mp = "";
                            try { mp = m.FileName ?? ""; } catch (Exception) { }
                            if (mp.Length > 0 && IsUnder(mp, Path.GetTempPath()))
                            {
                                flags.Add("module-loaded-from-temp");
                                break;
                            }
                        }
                    }
                    catch (Exception) { info.ModulesReadable = false; }

                    info.Flags = flags.ToArray();
                    processes.Add(info);
                }
            }
            lock (_lock)
            {
                _last = new ProcessInspectionResult
                {
                    State = "completed",
                    StartedAtUtc = _last.StartedAtUtc,
                    FinishedAtUtc = DateTimeOffset.UtcNow,
                    Processes = processes.ToArray(),
                    ProcessesInaccessible = inaccessible,
                    Truncated = truncated,
                    Message = "Process inspection completed: " + processes.Count + " process(es), " +
                              inaccessible + " with undisclosed executable paths."
                };
                _running = false;
            }
        }
        catch (Exception ex)
        {
            lock (_lock)
            {
                _last = new ProcessInspectionResult
                {
                    State = "failed",
                    StartedAtUtc = _last.StartedAtUtc,
                    FinishedAtUtc = DateTimeOffset.UtcNow,
                    Message = "Process inspection failed: " + ex.Message
                };
                _running = false;
            }
        }
    }

    private string? HashCached(string path)
    {
        string key = path;
        try
        {
            var fi = new FileInfo(LongPath.ForApi(path));
            key = path + "|" + fi.Length + "|" + fi.LastWriteTimeUtc.Ticks;
        }
        catch (Exception) { }
        lock (_lock)
        {
            if (_hashCache.TryGetValue(key, out string? cached)) return cached;
        }
        string? hash;
        try { hash = QuarantineStore.HashFileStreaming(path); }
        catch (Exception) { hash = null; }
        lock (_lock)
        {
            if (_hashCache.Count > 4096) _hashCache.Clear();
            _hashCache[key] = hash;
        }
        return hash;
    }

    private static string SafeName(Process p)
    {
        try { return p.ProcessName ?? ""; } catch (Exception) { return ""; }
    }

    private static bool SafeExists(string path)
    {
        try { return File.Exists(LongPath.ForApi(path)); } catch (Exception) { return false; }
    }

    private static bool IsUnder(string path, string directory) => FullScanWalker.IsUnder(path, directory);

    private static ProcessInspectionResult Clone(ProcessInspectionResult r) => new ProcessInspectionResult
    {
        State = r.State,
        StartedAtUtc = r.StartedAtUtc,
        FinishedAtUtc = r.FinishedAtUtc,
        Processes = r.Processes,
        ProcessesInaccessible = r.ProcessesInaccessible,
        Truncated = r.Truncated,
        Message = r.Message,
        Label = r.Label
    };
}

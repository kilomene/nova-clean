using Microsoft.Win32;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>A binary referenced by a system area, to be engine-scanned when it lies outside the scan roots.</summary>
public sealed class SystemAreaBinary
{
    public string Path = "";
    /// <summary>Human label, e.g. "service 'FooSvc'" — prefixed onto any detection detail.</summary>
    public string Area = "";
}

/// <summary>
/// Phase 3 §4: investigation of special system areas from TRUSTED METADATA —
/// the services/drivers registry, the scheduled-task store, startup
/// configuration, boot files, EFI reachability and Windows security
/// configuration. Strictly read-only: this probe NEVER modifies the boot
/// configuration, NEVER deletes or "repairs" a protected system file, and
/// NEVER changes a Windows security setting. What it produces is evidence:
/// counts of what was examined, findings (missing binaries, binaries in
/// user-writable locations, Defender-disabling policy values), and the list
/// of referenced binaries for the scan manager to check with the engine.
/// </summary>
public static class SystemAreasProbe
{
    private const int MaxFindings = 50;
    private const int MaxBinaries = 200;
    private const int MaxNotes = 8;

    public sealed class Result
    {
        public SystemAreasCoverageDto Coverage = new SystemAreasCoverageDto();
        public List<SystemAreaBinary> Binaries = new List<SystemAreaBinary>();
        public List<string> Notes = new List<string>();
    }

    public static Result Run()
    {
        var result = new Result();
        var findings = new List<string>();
        var security = new List<string>();
        var seenBinaries = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        List<string> profileDirs = ProfileDirectories();

        void AddBinary(string? path, string area)
        {
            if (string.IsNullOrEmpty(path)) return;
            if (result.Binaries.Count >= MaxBinaries) return;
            if (seenBinaries.Add(path))
                result.Binaries.Add(new SystemAreaBinary { Path = path, Area = area });
        }

        void CheckBinary(string? path, string area)
        {
            if (string.IsNullOrEmpty(path)) return;
            bool exists = SafeFileExists(path);
            if (!exists)
            {
                if (findings.Count < MaxFindings)
                    findings.Add(area + ": referenced binary not found on disk: " + path);
                return;
            }
            if (IsUserWritableLocation(path, profileDirs) && findings.Count < MaxFindings)
                findings.Add(area + ": binary lives in a user-writable location: " + path);
            AddBinary(path, area);
        }

        ProbeServices(result.Coverage, CheckBinary, result);
        ProbeScheduledTasks(result.Coverage, CheckBinary, result);
        ProbeStartup(result.Coverage, CheckBinary, result);
        ProbeBootAndEfi(result.Coverage, result);
        ProbeSecurityConfiguration(security, result);

        result.Coverage.Findings = findings.ToArray();
        result.Coverage.SecurityFindings = security.ToArray();
        return result;
    }

    // ---- Services & drivers (HKLM\SYSTEM\CurrentControlSet\Services) ----

    private static void ProbeServices(SystemAreasCoverageDto cov, Action<string?, string> check, Result result)
    {
        try
        {
            using RegistryKey? services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services == null) { Note(result, "Services registry key could not be opened; services/drivers were not examined."); return; }
            foreach (string name in services.GetSubKeyNames())
            {
                try
                {
                    using RegistryKey? svc = services.OpenSubKey(name);
                    if (svc == null) continue;
                    cov.ServicesExamined++;
                    int type = 0;
                    try { type = Convert.ToInt32(svc.GetValue("Type", 0)); } catch (Exception) { type = 0; }
                    if ((type & 0x1) != 0 || (type & 0x2) != 0) cov.DriversExamined++; // kernel / file-system driver
                    string? imagePath = svc.GetValue("ImagePath") as string;
                    string? resolved = ResolveImagePath(imagePath);
                    if (resolved != null) check(resolved, "service '" + name + "'");
                }
                catch (Exception) { /* one unreadable service must not sink the probe */ }
            }
        }
        catch (Exception ex) { Note(result, "Services probe failed: " + ex.Message); }
    }

    // ---- Scheduled tasks (%windir%\System32\Tasks) ----

    private static void ProbeScheduledTasks(SystemAreasCoverageDto cov, Action<string?, string> check, Result result)
    {
        try
        {
            string tasksDir = Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            if (!Directory.Exists(tasksDir)) { Note(result, "Scheduled-task store not found; tasks were not examined."); return; }
            int examined = 0;
            foreach (string file in EnumerateBounded(tasksDir, 5000))
            {
                examined++;
                try
                {
                    string xml = ReadBoundedText(file, 256 * 1024);
                    string? command = ExtractTaskCommand(xml);
                    if (command != null)
                    {
                        string taskName = Path.GetFileName(file);
                        check(ResolveImagePath(command), "scheduled task '" + taskName + "'");
                    }
                }
                catch (Exception) { /* unreadable task file: counted as examined, no binary extracted */ }
            }
            cov.ScheduledTasksExamined = examined;
        }
        catch (Exception ex) { Note(result, "Scheduled-task probe failed: " + ex.Message); }
    }

    internal static string? ExtractTaskCommand(string xml)
    {
        int open = xml.IndexOf("<Command>", StringComparison.OrdinalIgnoreCase);
        if (open < 0) return null;
        int start = open + "<Command>".Length;
        int close = xml.IndexOf("</Command>", start, StringComparison.OrdinalIgnoreCase);
        if (close < 0) return null;
        string raw = xml.Substring(start, close - start).Trim();
        raw = raw.Replace("&quot;", "\"").Replace("&amp;", "&").Replace("&lt;", "<").Replace("&gt;", ">");
        return raw.Length == 0 ? null : raw;
    }

    // ---- Startup configuration (Run / RunOnce, machine + per-user hives) ----

    private static void ProbeStartup(SystemAreasCoverageDto cov, Action<string?, string> check, Result result)
    {
        string[] runKeys =
        {
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run",
            @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce",
            @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run"
        };
        foreach (string keyPath in runKeys)
        {
            try
            {
                using RegistryKey? key = Registry.LocalMachine.OpenSubKey(keyPath);
                if (key != null) ExamineRunKey(key, "machine startup", cov, check);
            }
            catch (Exception) { /* counted via notes below if all fail */ }
        }
        // Per-user hives: only loaded hives (signed-in users) are readable.
        try
        {
            using RegistryKey? profileList = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            if (profileList != null)
            {
                foreach (string sid in profileList.GetSubKeyNames())
                {
                    if (sid.StartsWith("S-1-5-18") || sid.StartsWith("S-1-5-19") || sid.StartsWith("S-1-5-20")) continue;
                    bool anyLoaded = false;
                    foreach (string keyPath in runKeys.AsSpan(0, 2).ToArray())
                    {
                        try
                        {
                            using RegistryKey? key = Registry.Users.OpenSubKey(sid + @"\" + keyPath);
                            if (key != null) { anyLoaded = true; ExamineRunKey(key, "user startup (" + sid + ")", cov, check); }
                        }
                        catch (Exception) { /* hive not loaded */ }
                    }
                    if (!anyLoaded)
                        Note(result, "Startup entries for profile " + sid + " were not examined (registry hive not loaded — user not signed in).");
                }
            }
        }
        catch (Exception ex) { Note(result, "Per-user startup probe failed: " + ex.Message); }
    }

    private static void ExamineRunKey(RegistryKey key, string area, SystemAreasCoverageDto cov, Action<string?, string> check)
    {
        foreach (string valueName in key.GetValueNames())
        {
            try
            {
                cov.StartupEntriesExamined++;
                string? command = key.GetValue(valueName) as string;
                check(ResolveImagePath(command), area + " entry '" + valueName + "'");
            }
            catch (Exception) { /* skip unreadable value */ }
        }
    }

    // ---- Boot configuration & EFI (presence only — never modified) ----

    private static void ProbeBootAndEfi(SystemAreasCoverageDto cov, Result result)
    {
        try
        {
            string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            bool winload = SafeFileExists(Path.Combine(winDir, "System32", "winload.exe")) ||
                           SafeFileExists(Path.Combine(winDir, "System32", "winload.efi"));
            cov.BootFilesPresent = winload;
            if (!winload)
                Note(result, "Windows boot loader (winload) was not found at its expected location — reported as a finding; NOVA Clean never repairs boot files automatically.");

            string efiStatus = "not-mounted";
            try
            {
                foreach (DriveInfo d in DriveInfo.GetDrives())
                {
                    if (!d.IsReady) continue;
                    string format = "";
                    try { format = d.DriveFormat; } catch (Exception) { }
                    if (string.Equals(format, "FAT32", StringComparison.OrdinalIgnoreCase) &&
                        SafeDirectoryExists(Path.Combine(d.RootDirectory.FullName, "EFI")))
                    {
                        efiStatus = "mounted";
                        break;
                    }
                }
            }
            catch (Exception) { efiStatus = "inaccessible"; }
            cov.EfiStatus = efiStatus;
            if (efiStatus == "not-mounted")
                Note(result, "EFI system partition is not mounted with a drive letter; its contents were not scanned. Boot integrity is covered by the winload presence check only.");
        }
        catch (Exception ex) { Note(result, "Boot/EFI probe failed: " + ex.Message); }
    }

    // ---- Windows security configuration (observed, never changed) ----

    private static void ProbeSecurityConfiguration(List<string> security, Result result)
    {
        try
        {
            int findingsBefore = security.Count;
            CheckDword(security, Registry.LocalMachine,
                @"SOFTWARE\Microsoft\Windows Defender", "DisableAntiSpyware",
                "Defender DisableAntiSpyware is SET (=1): Windows Defender anti-spyware is disabled by policy/value.");
            CheckDword(security, Registry.LocalMachine,
                @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware",
                "Defender DisableAntiSpyware POLICY is set (=1): Windows Defender is disabled by group policy.");
            CheckDword(security, Registry.LocalMachine,
                @"SOFTWARE\Microsoft\Windows Defender\Real-Time Protection", "DisableRealtimeMonitoring",
                "Defender real-time monitoring is disabled (DisableRealtimeMonitoring=1).");
            // Tamper Protection state is informational.
            try
            {
                using RegistryKey? features = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Features");
                object? tp = features?.GetValue("TamperProtection");
                if (tp != null)
                    security.Add("Defender TamperProtection value is " + Convert.ToInt32(tp) + " (5 = on). NOVA Clean reports this; it never changes it.");
            }
            catch (Exception) { }
            if (security.Count == findingsBefore)
                security.Add("No Defender-disabling values found (DisableAntiSpyware / DisableRealtimeMonitoring are not set).");
        }
        catch (Exception ex) { Note(result, "Security-configuration probe failed: " + ex.Message); }
    }

    private static void CheckDword(List<string> security, RegistryKey root, string keyPath, string valueName, string finding)
    {
        try
        {
            using RegistryKey? key = root.OpenSubKey(keyPath);
            object? v = key?.GetValue(valueName);
            if (v != null && Convert.ToInt32(v) == 1) security.Add(finding);
        }
        catch (Exception) { /* unreadable = not reported as set */ }
    }

    // ---- Helpers ----

    private static void Note(Result result, string note)
    {
        if (result.Notes.Count < MaxNotes) result.Notes.Add(note);
    }

    private static bool SafeFileExists(string path)
    {
        try { return File.Exists(LongPath.ForApi(path)); } catch (Exception) { return false; }
    }

    private static bool SafeDirectoryExists(string path)
    {
        try { return Directory.Exists(LongPath.ForApi(path)); } catch (Exception) { return false; }
    }

    private static IEnumerable<string> EnumerateBounded(string dir, int max)
    {
        var list = new List<string>();
        var stack = new Stack<string>();
        stack.Push(dir);
        while (stack.Count > 0 && list.Count < max)
        {
            string current = stack.Pop();
            string[] files = Array.Empty<string>();
            string[] dirs = Array.Empty<string>();
            try { files = Directory.GetFiles(LongPath.ForApi(current)); } catch (Exception) { }
            try { dirs = Directory.GetDirectories(LongPath.ForApi(current)); } catch (Exception) { }
            foreach (string f in files)
            {
                list.Add(LongPath.Display(f));
                if (list.Count >= max) break;
            }
            foreach (string d in dirs) stack.Push(LongPath.Display(d));
        }
        return list;
    }

    private static string ReadBoundedText(string path, int maxBytes)
    {
        using var fs = new FileStream(LongPath.ForApi(path), FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        byte[] buffer = new byte[Math.Min(maxBytes, (int)Math.Min(fs.Length, maxBytes))];
        int read = 0;
        while (read < buffer.Length)
        {
            int n = fs.Read(buffer, read, buffer.Length - read);
            if (n <= 0) break;
            read += n;
        }
        // Task files are UTF-16LE (with BOM) or UTF-8 — pick by BOM, else UTF-8.
        if (read >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE)
            return System.Text.Encoding.Unicode.GetString(buffer, 0, read);
        return System.Text.Encoding.UTF8.GetString(buffer, 0, read);
    }

    /// <summary>
    /// Resolve a service/task/startup command line to the binary path it
    /// launches: strip arguments and quotes, expand environment variables,
    /// and resolve the well-known relative forms (\SystemRoot\, System32\,
    /// bare driver names) against the Windows directory.
    /// </summary>
    internal static string? ResolveImagePath(string? raw)
    {
        if (string.IsNullOrWhiteSpace(raw)) return null;
        string s = raw.Trim();
        string pathPart;
        if (s.StartsWith("\"", StringComparison.Ordinal))
        {
            int end = s.IndexOf('"', 1);
            pathPart = end > 1 ? s.Substring(1, end - 1) : s.Trim('"');
        }
        else
        {
            int sp = s.IndexOf(' ');
            pathPart = sp > 0 ? s.Substring(0, sp) : s;
        }
        pathPart = pathPart.Trim().Trim('"');
        if (pathPart.Length == 0) return null;
        if (pathPart.StartsWith(@"\??\", StringComparison.Ordinal)) pathPart = pathPart.Substring(4);
        pathPart = Environment.ExpandEnvironmentVariables(pathPart);
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        if (pathPart.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase))
            pathPart = Path.Combine(winDir, pathPart.Substring(@"\SystemRoot\".Length));
        else if (pathPart.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase) ||
                 pathPart.StartsWith(@"system32\", StringComparison.OrdinalIgnoreCase))
            pathPart = Path.Combine(winDir, pathPart);
        else if (!Path.IsPathFullyQualified(pathPart))
            pathPart = Path.Combine(winDir, "System32", pathPart);
        return pathPart;
    }

    private static List<string> ProfileDirectories()
    {
        var dirs = new List<string>();
        try
        {
            using RegistryKey? profileList = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList");
            if (profileList != null)
            {
                foreach (string sid in profileList.GetSubKeyNames())
                {
                    using RegistryKey? key = profileList.OpenSubKey(sid);
                    string? path = key?.GetValue("ProfileImagePath") as string;
                    if (!string.IsNullOrEmpty(path))
                        dirs.Add(Environment.ExpandEnvironmentVariables(path));
                }
            }
        }
        catch (Exception) { }
        return dirs;
    }

    private static bool IsUserWritableLocation(string path, List<string> profileDirs)
    {
        string temp = Path.GetTempPath();
        if (FullScanWalker.IsUnder(path, temp)) return true;
        foreach (string profile in profileDirs)
            if (FullScanWalker.IsUnder(path, profile)) return true;
        return false;
    }
}

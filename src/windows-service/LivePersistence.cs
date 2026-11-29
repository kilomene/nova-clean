using System.Diagnostics;
using System.Security.Cryptography.X509Certificates;
using System.Xml.Linq;
using Microsoft.Win32;

namespace NovaClean.Service;

/// <summary>
/// Phase 5 §3: persistence investigation of the LIVE system, plus the
/// severe-compromise assessment (spec §6) and the tamper-setting reads the
/// remediation planner needs.
///
/// The investigation is EVIDENCE COLLECTION ONLY: it never edits the
/// registry, never deletes a task, never condemns an entry on presence
/// alone. Every entry is classified by <see cref="PersistenceClassification"/>
/// against the service's real detections: an entry is "attributed" only
/// when its target matches a detected file; a legitimate entry in a system
/// location stays "known-system-location" and is never proposed for
/// removal by the planner (the engine's trace map attributes by target
/// reference, so unattributed entries never enter a plan at all).
///
/// Entry id grammar (stable across collect / recheck / execute):
///   live:registry:&lt;HIVE&gt;\&lt;key path&gt;::&lt;value name&gt;
///   live:service:&lt;service name&gt;
///   live:task:&lt;task name, \-separated relative to the Tasks store&gt;
///   live:startup:&lt;full file path&gt;
///   live:hosts:&lt;hostname&gt;
/// </summary>
public sealed class LiveInvestigationData
{
    public List<PersistenceEntryInfo> Entries = new List<PersistenceEntryInfo>();
    public List<string> Notes = new List<string>();
    public List<string> SecurityFindings = new List<string>();
    /// <summary>Current Defender exclusion paths (the "defender.exclusions" setting).</summary>
    public List<string> DefenderExclusions = new List<string>();
}

public static class LivePersistence
{
    private const int MaxServices = 1000;
    private const int MaxTasks = 500;
    private const string RunPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string RunOncePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    private const string WowRunPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    private const string WowRunOncePath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

    public const string DefenderExclusionsSetting = "defender.exclusions";

    /// <summary>The fixed §6 guidance shown when the severe-compromise
    /// assessment fires. Plain words, no eradication promises.</summary>
    public const string SevereGuidance =
        "The evidence suggests a compromise deeper than ordinary file infection (boot, driver, or security-configuration level). " +
        "Do NOT rely on in-place file cleanup alone. Preserve evidence first: leave quarantine contents and the service logs in place, and export the recovery report. " +
        "Disconnect the PC from the network. Clean the machine from trusted recovery media (a NOVA Clean recovery environment or Microsoft installation media created on a CLEAN computer), " +
        "and strongly consider a clean Windows reinstall from that trusted media — ordinary file deletion cannot repair a compromised boot chain or firmware. " +
        "Protect user data by copying documents (not programs) to external storage and scanning them on a clean system before restoring.";

    // ---------------- collection ----------------

    public static LiveInvestigationData Collect(IReadOnlyCollection<string> detectionPaths)
    {
        var data = new LiveInvestigationData();
        CollectRunKeys(data);
        CollectServices(data);
        CollectTasks(data);
        CollectStartupFolders(data);
        CollectIfeoAndAppInit(data);
        CollectWinlogon(data);
        CollectHosts(data);
        CollectDefenderConfig(data);
        CollectBootCheck(data);
        ClassifyAll(data, detectionPaths);
        return data;
    }

    private static void ClassifyAll(LiveInvestigationData data, IReadOnlyCollection<string> detectionPaths)
    {
        foreach (var e in data.Entries)
        {
            e.TargetExists = e.TargetPath.Length > 0 && SafeExists(e.TargetPath);
            var (classification, evidence) = PersistenceClassification.Classify(
                e.TargetPath, detectionPaths, SafeExists, SignerPresent);
            e.Classification = classification;
            e.Evidence = evidence;
        }
    }

    private static bool SafeExists(string path)
    {
        try { return File.Exists(path); } catch (Exception) { return false; }
    }

    /// <summary>Authenticode PRESENCE only (the codebase pattern from the
    /// tunnel supervisor): a certificate embedded in the file. Presence is
    /// not validation and is reported as exactly that.</summary>
    private static bool? SignerPresent(string path)
    {
        string ext = Path.GetExtension(path);
        if (!(ext.Equals(".exe", StringComparison.OrdinalIgnoreCase) ||
              ext.Equals(".dll", StringComparison.OrdinalIgnoreCase) ||
              ext.Equals(".sys", StringComparison.OrdinalIgnoreCase) ||
              ext.Equals(".com", StringComparison.OrdinalIgnoreCase) ||
              ext.Equals(".scr", StringComparison.OrdinalIgnoreCase)))
            return null;
        if (!SafeExists(path)) return null;
        try
        {
            using var cert = X509Certificate.CreateFromSignedFile(path);
            return cert != null;
        }
        catch (Exception) { return false; }
    }

    private static void CollectRunKeys(LiveInvestigationData data)
    {
        ReadRunKey(data, Registry.LocalMachine, RunPath, @"HKLM\" + RunPath, "registry-run");
        ReadRunKey(data, Registry.LocalMachine, RunOncePath, @"HKLM\" + RunOncePath, "registry-run-once");
        ReadRunKey(data, Registry.LocalMachine, WowRunPath, @"HKLM\" + WowRunPath, "registry-run");
        ReadRunKey(data, Registry.LocalMachine, WowRunOncePath, @"HKLM\" + WowRunOncePath, "registry-run-once");
        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames())
            {
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) continue;
                if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                ReadRunKey(data, Registry.Users, sid + @"\" + RunPath, @"HKU\" + sid + @"\" + RunPath, "registry-run");
                ReadRunKey(data, Registry.Users, sid + @"\" + RunOncePath, @"HKU\" + sid + @"\" + RunOncePath, "registry-run-once");
            }
        }
        catch (Exception ex) { data.Notes.Add("Per-user Run keys could not be enumerated: " + ex.Message); }
    }

    private static void ReadRunKey(LiveInvestigationData data, RegistryKey root, string subPath, string location, string kind)
    {
        try
        {
            using RegistryKey? key = root.OpenSubKey(subPath);
            if (key == null) return;
            foreach (string name in key.GetValueNames())
            {
                if (name.Length == 0) continue; // the (Default) value is not a startup entry
                object? raw = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                string target = raw?.ToString() ?? "";
                if (target.Length == 0) continue;
                data.Entries.Add(new PersistenceEntryInfo
                {
                    Id = "live:registry:" + location + "::" + name,
                    Kind = kind,
                    Name = name,
                    Target = target,
                    Location = location,
                    TargetPath = PersistenceClassification.ExtractTargetPath(target)
                });
            }
        }
        catch (Exception ex) { data.Notes.Add("Run key " + location + " could not be read: " + ex.Message); }
    }

    private static void CollectServices(LiveInvestigationData data)
    {
        try
        {
            using RegistryKey? services = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services");
            if (services == null) { data.Notes.Add("Services registry key could not be opened; services/drivers were not examined."); return; }
            int count = 0;
            foreach (string name in services.GetSubKeyNames())
            {
                if (count >= MaxServices) { data.Notes.Add("Service enumeration capped at " + MaxServices + " entries."); break; }
                try
                {
                    using RegistryKey? svc = services.OpenSubKey(name);
                    if (svc == null) continue;
                    string? imagePath = svc.GetValue("ImagePath") as string;
                    if (string.IsNullOrWhiteSpace(imagePath)) continue;
                    int type = 0;
                    try { type = Convert.ToInt32(svc.GetValue("Type", 0)); } catch (Exception) { }
                    int start = -1;
                    try { start = Convert.ToInt32(svc.GetValue("Start", -1)); } catch (Exception) { }
                    count++;
                    bool isDriver = (type & 0x1) != 0 || (type & 0x2) != 0;
                    data.Entries.Add(new PersistenceEntryInfo
                    {
                        Id = "live:service:" + name,
                        Kind = isDriver ? "driver" : "service",
                        Name = name,
                        Target = imagePath,
                        Location = @"HKLM\SYSTEM\CurrentControlSet\Services\" + name,
                        TargetPath = SystemAreasProbe.ResolveImagePath(imagePath) ?? ""
                    });
                    if (start == 4 && (name.Equals("WinDefend", StringComparison.OrdinalIgnoreCase) ||
                                       name.Equals("WdNisSvc", StringComparison.OrdinalIgnoreCase) ||
                                       name.Equals("SecurityHealthService", StringComparison.OrdinalIgnoreCase) ||
                                       name.Equals("wuauserv", StringComparison.OrdinalIgnoreCase)))
                    {
                        data.SecurityFindings.Add("Security service '" + name + "' is DISABLED (Start=4) in the services registry — a healthy Windows does not disable its own security services.");
                    }
                }
                catch (Exception) { /* one unreadable service must not sink the investigation */ }
            }
        }
        catch (Exception ex) { data.Notes.Add("Services could not be enumerated: " + ex.Message); }
    }

    private static void CollectTasks(LiveInvestigationData data)
    {
        try
        {
            string tasksDir = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks");
            if (!Directory.Exists(tasksDir)) { data.Notes.Add("Scheduled-task store not found; tasks were not examined."); return; }
            int count = 0;
            foreach (string file in EnumerateFilesBounded(tasksDir, MaxTasks))
            {
                count++;
                try
                {
                    string xml = ReadBoundedText(file, 256 * 1024);
                    var (command, arguments) = ExtractTaskExec(xml);
                    if (command == null) continue;
                    string taskName = file.Substring(tasksDir.Length).TrimStart('\\');
                    data.Entries.Add(new PersistenceEntryInfo
                    {
                        Id = "live:task:" + taskName,
                        Kind = "scheduled-task",
                        Name = taskName,
                        Target = arguments.Length > 0 ? command + " " + arguments : command,
                        Location = file,
                        TargetPath = PersistenceClassification.ExtractTargetPath(command)
                    });
                }
                catch (Exception) { /* unparsable task file: skipped, never guessed */ }
            }
            if (count >= MaxTasks) data.Notes.Add("Scheduled-task enumeration capped at " + MaxTasks + " files.");
        }
        catch (Exception ex) { data.Notes.Add("Scheduled tasks could not be enumerated: " + ex.Message); }
    }

    /// <summary>Extracts the first Exec action's Command + Arguments from a
    /// task XML document. Namespace-agnostic (task XML carries a default
    /// namespace). Returns (null, "") when there is no Exec action.</summary>
    internal static (string? Command, string Arguments) ExtractTaskExec(string xml)
    {
        try
        {
            var doc = XDocument.Parse(xml);
            var exec = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Exec");
            if (exec == null) return (null, "");
            string? command = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value?.Trim();
            string arguments = exec.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value?.Trim() ?? "";
            if (string.IsNullOrWhiteSpace(command)) return (null, "");
            return (command, arguments);
        }
        catch (Exception) { return (null, ""); }
    }

    private static void CollectStartupFolders(LiveInvestigationData data)
    {
        var folders = new List<string>
        {
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData),
                @"Microsoft\Windows\Start Menu\Programs\Startup")
        };
        foreach (var profile in UserProfiles.Enumerate())
        {
            folders.Add(Path.Combine(profile.ProfileRoot,
                @"AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup"));
        }
        foreach (string folder in folders)
        {
            try
            {
                if (!Directory.Exists(folder)) continue;
                foreach (string file in Directory.EnumerateFiles(folder))
                {
                    if (Path.GetFileName(file).Equals("desktop.ini", StringComparison.OrdinalIgnoreCase)) continue;
                    data.Entries.Add(new PersistenceEntryInfo
                    {
                        Id = "live:startup:" + file,
                        Kind = "startup-folder",
                        Name = Path.GetFileName(file),
                        Target = file,
                        Location = folder,
                        TargetPath = file
                    });
                }
            }
            catch (Exception ex) { data.Notes.Add("Startup folder " + folder + " could not be read: " + ex.Message); }
        }
    }

    private static void CollectIfeoAndAppInit(LiveInvestigationData data)
    {
        try
        {
            using RegistryKey? ifeo = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options");
            if (ifeo != null)
            {
                foreach (string exe in ifeo.GetSubKeyNames())
                {
                    using RegistryKey? sub = ifeo.OpenSubKey(exe);
                    string? debugger = sub?.GetValue("Debugger") as string;
                    if (string.IsNullOrWhiteSpace(debugger)) continue;
                    string location = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options\" + exe;
                    data.Entries.Add(new PersistenceEntryInfo
                    {
                        Id = "live:registry:" + location + "::Debugger",
                        Kind = "ifeo-debugger",
                        Name = exe + " (IFEO Debugger)",
                        Target = debugger,
                        Location = location,
                        TargetPath = PersistenceClassification.ExtractTargetPath(debugger)
                    });
                }
            }
        }
        catch (Exception ex) { data.Notes.Add("IFEO persistence could not be examined: " + ex.Message); }
        try
        {
            using RegistryKey? win = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows");
            string? appInit = win?.GetValue("AppInit_DLLs") as string;
            if (!string.IsNullOrWhiteSpace(appInit))
            {
                const string location = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows";
                data.Entries.Add(new PersistenceEntryInfo
                {
                    Id = "live:registry:" + location + "::AppInit_DLLs",
                    Kind = "app-init",
                    Name = "AppInit_DLLs",
                    Target = appInit,
                    Location = location,
                    TargetPath = PersistenceClassification.ExtractTargetPath(appInit)
                });
            }
        }
        catch (Exception ex) { data.Notes.Add("AppInit_DLLs could not be examined: " + ex.Message); }
    }

    private static void CollectWinlogon(LiveInvestigationData data)
    {
        try
        {
            const string location = @"HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon";
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(location);
            if (key == null) return;
            string? shell = key.GetValue("Shell") as string;
            if (!string.IsNullOrWhiteSpace(shell) &&
                !shell.Trim().TrimEnd(',').Equals("explorer.exe", StringComparison.OrdinalIgnoreCase))
            {
                data.Entries.Add(new PersistenceEntryInfo
                {
                    Id = "live:registry:" + location + "::Shell",
                    Kind = "registry-run",
                    Name = "Winlogon Shell",
                    Target = shell,
                    Location = location,
                    TargetPath = PersistenceClassification.ExtractTargetPath(shell)
                });
            }
            string? userinit = key.GetValue("Userinit") as string;
            string expected = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "system32", "userinit.exe") + ",";
            if (!string.IsNullOrWhiteSpace(userinit) &&
                !userinit.Trim().Equals(expected, StringComparison.OrdinalIgnoreCase) &&
                !userinit.Trim().Equals("C:\\Windows\\system32\\userinit.exe,", StringComparison.OrdinalIgnoreCase))
            {
                data.Entries.Add(new PersistenceEntryInfo
                {
                    Id = "live:registry:" + location + "::Userinit",
                    Kind = "registry-run",
                    Name = "Winlogon Userinit",
                    Target = userinit,
                    Location = location,
                    TargetPath = PersistenceClassification.ExtractTargetPath(userinit)
                });
            }
        }
        catch (Exception ex) { data.Notes.Add("Winlogon configuration could not be examined: " + ex.Message); }
    }

    private static void CollectHosts(LiveInvestigationData data)
    {
        string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
            "System32", "drivers", "etc", "hosts");
        try
        {
            if (!File.Exists(hostsPath)) return;
            foreach (string rawLine in File.ReadLines(hostsPath))
            {
                string line = rawLine.Trim();
                if (line.Length == 0 || line.StartsWith("#")) continue;
                int hash = line.IndexOf('#');
                if (hash >= 0) line = line.Substring(0, hash).Trim();
                string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length < 2) continue;
                for (int i = 1; i < parts.Length; i++)
                {
                    string host = parts[i];
                    data.Entries.Add(new PersistenceEntryInfo
                    {
                        Id = "live:hosts:" + host,
                        Kind = "hosts-entry",
                        Name = host,
                        Target = line,
                        Location = hostsPath,
                        TargetPath = ""
                    });
                    string lower = host.ToLowerInvariant();
                    if (lower.Contains("windowsupdate") || lower.Contains("update.microsoft") ||
                        lower.Contains("download.microsoft") || lower.Contains("defender") ||
                        lower.Contains("smartscreen") || lower.Contains("virustotal"))
                    {
                        data.SecurityFindings.Add("Hosts file redirects a security/update hostname: '" + host + "' -> " + parts[0] + " (line: " + line + ").");
                    }
                }
            }
        }
        catch (Exception ex) { data.Notes.Add("Hosts file could not be read: " + ex.Message); }
    }

    private static void CollectDefenderConfig(LiveInvestigationData data)
    {
        CheckDefenderDword(data, @"SOFTWARE\Microsoft\Windows Defender", "DisableAntiSpyware",
            "Defender DisableAntiSpyware is SET (=1) in the live registry: Windows Defender anti-spyware is disabled by value/policy.");
        CheckDefenderDword(data, @"SOFTWARE\Microsoft\Windows Defender", "DisableRealtimeMonitoring",
            "Defender DisableRealtimeMonitoring is SET (=1) in the live registry: Defender real-time monitoring is disabled by value/policy.");
        CheckDefenderDword(data, @"SOFTWARE\Policies\Microsoft\Windows Defender", "DisableAntiSpyware",
            "Defender DisableAntiSpyware is SET (=1) by POLICY in the live registry.");
        try
        {
            using RegistryKey? exclusions = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
            if (exclusions != null)
            {
                foreach (string name in exclusions.GetValueNames())
                {
                    if (name.Length == 0) continue;
                    data.DefenderExclusions.Add(name);
                    data.SecurityFindings.Add("Defender exclusion present in the live registry: " + name + " is excluded from Defender scanning.");
                }
            }
        }
        catch (Exception ex) { data.Notes.Add("Defender exclusions could not be read: " + ex.Message); }
    }

    private static void CheckDefenderDword(LiveInvestigationData data, string keyPath, string valueName, string finding)
    {
        try
        {
            using RegistryKey? key = Registry.LocalMachine.OpenSubKey(keyPath);
            if (key == null) return;
            object? v = key.GetValue(valueName);
            if (v != null && Convert.ToInt32(v) == 1) data.SecurityFindings.Add(finding);
        }
        catch (Exception) { /* a single unreadable value is not a finding either way */ }
    }

    private static void CollectBootCheck(LiveInvestigationData data)
    {
        string winDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
        bool winloadExe = SafeExists(Path.Combine(winDir, "System32", "winload.exe"));
        bool winloadEfi = SafeExists(Path.Combine(winDir, "System32", "winload.efi"));
        if (!winloadExe && !winloadEfi)
            data.SecurityFindings.Add("Windows boot loader files (winload.exe / winload.efi) were NOT found under " +
                Path.Combine(winDir, "System32") + " — the boot configuration could not be verified as intact.");
    }

    // ---------------- settings (tamper surface the planner can restore) ----------------

    /// <summary>Current value of a restorable setting. "defender.exclusions"
    /// is the ';'-joined sorted exclusion path list ("" when none).</summary>
    public static string ReadSetting(string key)
    {
        if (key == DefenderExclusionsSetting)
        {
            try
            {
                using RegistryKey? exclusions = Registry.LocalMachine.OpenSubKey(@"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths");
                if (exclusions == null) return "";
                var names = exclusions.GetValueNames().Where(n => n.Length > 0).OrderBy(n => n, StringComparer.OrdinalIgnoreCase);
                return string.Join(";", names);
            }
            catch (Exception) { return ""; }
        }
        return "";
    }

    /// <summary>Writes a setting's clean value. For "defender.exclusions"
    /// the Exclusions\Paths key is made to contain exactly the clean set
    /// (values are DWORD 0 by Defender convention). Returns false with an
    /// honest error when the write is refused (e.g. Defender tamper
    /// protection defending its own key on a real machine).</summary>
    public static bool RestoreSetting(string key, string cleanValue, out string error)
    {
        error = "";
        if (key != DefenderExclusionsSetting) { error = "Setting '" + key + "' is not restorable by the live executor."; return false; }
        try
        {
            var cleanSet = new HashSet<string>(
                cleanValue.Split(';', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries),
                StringComparer.OrdinalIgnoreCase);
            using RegistryKey? exclusions = Registry.LocalMachine.OpenSubKey(
                @"SOFTWARE\Microsoft\Windows Defender\Exclusions\Paths", writable: true);
            if (exclusions == null) { error = "Defender exclusions key could not be opened for writing."; return false; }
            foreach (string name in exclusions.GetValueNames())
            {
                if (name.Length == 0) continue;
                if (!cleanSet.Contains(name)) exclusions.DeleteValue(name, throwOnMissingValue: false);
            }
            foreach (string name in cleanSet)
            {
                if (exclusions.GetValue(name) == null) exclusions.SetValue(name, 0, RegistryValueKind.DWord);
            }
            return true;
        }
        catch (Exception ex) { error = ex.Message; return false; }
    }

    // ---------------- targeted re-read (identity re-verification) ----------------

    /// <summary>Re-reads ONE entry by id, for the approval gate's identity
    /// re-check. Returns false when the entry no longer exists.</summary>
    public static bool TryGetEntry(string id, out PersistenceEntryInfo? entry)
    {
        entry = null;
        try
        {
            if (id.StartsWith("live:registry:", StringComparison.Ordinal))
            {
                string rest = id.Substring("live:registry:".Length);
                int sep = rest.LastIndexOf("::", StringComparison.Ordinal);
                if (sep < 0) return false;
                string location = rest.Substring(0, sep);
                string valueName = rest.Substring(sep + 2);
                if (!TryOpenLocation(location, writable: false, out RegistryKey? root, out string subPath) || root == null) return false;
                using (root)
                using (RegistryKey? key = root.OpenSubKey(subPath))
                {
                    if (key == null) return false;
                    object? raw = key.GetValue(valueName, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                    if (raw == null) return false;
                    string target = raw.ToString() ?? "";
                    entry = new PersistenceEntryInfo
                    {
                        Id = id, Kind = "registry-run", Name = valueName, Target = target,
                        Location = location, TargetPath = PersistenceClassification.ExtractTargetPath(target)
                    };
                    return true;
                }
            }
            if (id.StartsWith("live:service:", StringComparison.Ordinal))
            {
                string name = id.Substring("live:service:".Length);
                using RegistryKey? svc = Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Services\" + name);
                if (svc == null) return false;
                string? imagePath = svc.GetValue("ImagePath") as string;
                if (string.IsNullOrWhiteSpace(imagePath)) return false;
                int type = 0;
                try { type = Convert.ToInt32(svc.GetValue("Type", 0)); } catch (Exception) { }
                entry = new PersistenceEntryInfo
                {
                    Id = id, Kind = (type & 0x3) != 0 ? "driver" : "service", Name = name, Target = imagePath,
                    Location = @"HKLM\SYSTEM\CurrentControlSet\Services\" + name,
                    TargetPath = SystemAreasProbe.ResolveImagePath(imagePath) ?? ""
                };
                return true;
            }
            if (id.StartsWith("live:task:", StringComparison.Ordinal))
            {
                string taskName = id.Substring("live:task:".Length);
                string file = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows), "System32", "Tasks", taskName);
                if (!File.Exists(file)) return false;
                var (command, arguments) = ExtractTaskExec(ReadBoundedText(file, 256 * 1024));
                if (command == null) return false;
                entry = new PersistenceEntryInfo
                {
                    Id = id, Kind = "scheduled-task", Name = taskName,
                    Target = arguments.Length > 0 ? command + " " + arguments : command,
                    Location = file, TargetPath = PersistenceClassification.ExtractTargetPath(command)
                };
                return true;
            }
            if (id.StartsWith("live:startup:", StringComparison.Ordinal))
            {
                string file = id.Substring("live:startup:".Length);
                if (!File.Exists(file)) return false;
                entry = new PersistenceEntryInfo
                {
                    Id = id, Kind = "startup-folder", Name = Path.GetFileName(file), Target = file,
                    Location = Path.GetDirectoryName(file) ?? "", TargetPath = file
                };
                return true;
            }
            if (id.StartsWith("live:hosts:", StringComparison.Ordinal))
            {
                string host = id.Substring("live:hosts:".Length);
                string hostsPath = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),
                    "System32", "drivers", "etc", "hosts");
                foreach (string rawLine in File.ReadLines(hostsPath))
                {
                    string line = rawLine.Trim();
                    if (line.Length == 0 || line.StartsWith("#")) continue;
                    string[] parts = line.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
                    if (parts.Length >= 2 && parts.Skip(1).Any(p => p.Equals(host, StringComparison.OrdinalIgnoreCase)))
                    {
                        entry = new PersistenceEntryInfo
                        {
                            Id = id, Kind = "hosts-entry", Name = host, Target = line,
                            Location = hostsPath, TargetPath = ""
                        };
                        return true;
                    }
                }
                return false;
            }
        }
        catch (Exception) { return false; }
        return false;
    }

    /// <summary>Parses a registry Location ("HKLM\...", "HKCU\...",
    /// "HKU\&lt;sid&gt;\...") into an opened root + subkey path. The caller
    /// disposes the returned root.</summary>
    internal static bool TryOpenLocation(string location, bool writable, out RegistryKey? root, out string subPath)
    {
        root = null;
        subPath = "";
        try
        {
            if (location.StartsWith(@"HKLM\", StringComparison.OrdinalIgnoreCase))
            {
                root = Registry.LocalMachine;
                subPath = location.Substring(5);
                return true;
            }
            if (location.StartsWith(@"HKCU\", StringComparison.OrdinalIgnoreCase))
            {
                root = Registry.CurrentUser;
                subPath = location.Substring(5);
                return true;
            }
            if (location.StartsWith(@"HKU\", StringComparison.OrdinalIgnoreCase))
            {
                root = Registry.Users;
                subPath = location.Substring(4);
                return true;
            }
        }
        catch (Exception) { root = null; }
        return false;
    }

    // ---------------- processes ----------------

    /// <summary>Running processes as (image name, exe path when disclosed).</summary>
    public static List<(string Name, string Path)> RunningProcesses()
    {
        var list = new List<(string, string)>();
        foreach (var p in Process.GetProcesses())
        {
            try
            {
                string name = p.ProcessName + ".exe";
                string path = "";
                try { path = p.MainModule?.FileName ?? ""; } catch (Exception) { }
                list.Add((name, path));
            }
            catch (Exception) { }
            finally { p.Dispose(); }
        }
        return list;
    }

    // ---------------- severe-compromise assessment (spec §6) ----------------

    /// <summary>
    /// Counts severe-compromise SIGNALS from collected evidence. Severe =
    /// at least two signals, OR any single boot/driver/Defender-service
    /// signal (those cannot be produced by an ordinary file infection).
    /// The assessment never acts — it changes what the product RECOMMENDS.
    /// </summary>
    public static (string Assessment, List<string> Evidence) AssessSeverity(
        LiveInvestigationData data, IReadOnlyCollection<string> detectionPaths)
    {
        var evidence = new List<string>();
        bool hardSignal = false;
        foreach (string f in data.SecurityFindings)
        {
            if (f.Contains("DisableAntiSpyware") || f.Contains("DisableRealtimeMonitoring"))
                evidence.Add("Security-configuration tampering: " + f);
            else if (f.Contains("is DISABLED (Start=4)"))
            {
                evidence.Add(f);
                hardSignal = true;
            }
            else if (f.Contains("boot loader files"))
            {
                evidence.Add(f);
                hardSignal = true;
            }
            else if (f.Contains("Hosts file redirects"))
                evidence.Add(f);
        }
        var attributed = data.Entries.Where(e => e.Classification == "attributed-to-detection").ToList();
        if (attributed.Any(e => e.Kind == "driver"))
        {
            evidence.Add("A kernel/file-system DRIVER persistence entry is attributed to a detection: " +
                attributed.First(e => e.Kind == "driver").Id + ".");
            hardSignal = true;
        }
        var kinds = attributed.Select(e => e.Kind).Distinct().Count();
        if (kinds >= 3)
            evidence.Add("Detections hold persistence through " + kinds + " distinct mechanisms (" +
                string.Join(", ", attributed.Select(e => e.Kind).Distinct()) + ") — a coordinated, entrenched infection.");
        foreach (string det in detectionPaths)
        {
            string dir = Path.GetDirectoryName(det) ?? "";
            if (dir.Length > 0 && data.DefenderExclusions.Any(x => x.Equals(dir, StringComparison.OrdinalIgnoreCase)))
                evidence.Add("A Defender exclusion covers the directory of a detected file (" + dir + ") — the infection arranged to be invisible to Defender.");
        }
        bool severe = hardSignal || evidence.Count >= 2;
        return (severe ? "severe-compromise-suspected" : "no-severe-indicators", evidence);
    }

    // ---------------- bounded file helpers ----------------

    private static IEnumerable<string> EnumerateFilesBounded(string dir, int max)
    {
        var stack = new Stack<string>();
        stack.Push(dir);
        int yielded = 0;
        while (stack.Count > 0 && yielded < max)
        {
            string current = stack.Pop();
            string[] files;
            string[] subdirs;
            try { files = Directory.GetFiles(current); } catch (Exception) { files = Array.Empty<string>(); }
            foreach (string f in files)
            {
                if (yielded >= max) yield break;
                yielded++;
                yield return f;
            }
            try { subdirs = Directory.GetDirectories(current); } catch (Exception) { subdirs = Array.Empty<string>(); }
            foreach (string d in subdirs)
            {
                // Never descend reparse points (loop safety, same policy as the scanner).
                try { if ((File.GetAttributes(d) & FileAttributes.ReparsePoint) != 0) continue; }
                catch (Exception) { continue; }
                stack.Push(d);
            }
        }
    }

    private static string ReadBoundedText(string path, int maxBytes)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
        int toRead = (int)Math.Min(stream.Length, maxBytes);
        var buffer = new byte[toRead];
        int read = 0;
        while (read < toRead)
        {
            int n = stream.Read(buffer, read, toRead - read);
            if (n <= 0) break;
            read += n;
        }
        return DecodeText(buffer, read);
    }

    /// <summary>BOM-aware decoding for bounded file reads. Encoding MUST
    /// be detected, not assumed: Windows task files are UTF-16LE (BOM
    /// FF FE), and decoding them as UTF-8 turns the XML into NUL-strewn
    /// garbage whose parse fails silently — the live task collector was
    /// blind to every real task file until the Phase 5 gate planted one
    /// and the remediation plan came back without it. Internal for tests.</summary>
    internal static string DecodeText(byte[] buffer, int read)
    {
        if (read >= 2 && buffer[0] == 0xFF && buffer[1] == 0xFE)
            return System.Text.Encoding.Unicode.GetString(buffer, 2, read - 2);
        if (read >= 2 && buffer[0] == 0xFE && buffer[1] == 0xFF)
            return System.Text.Encoding.BigEndianUnicode.GetString(buffer, 2, read - 2);
        if (read >= 3 && buffer[0] == 0xEF && buffer[1] == 0xBB && buffer[2] == 0xBF)
            return System.Text.Encoding.UTF8.GetString(buffer, 3, read - 3);
        return System.Text.Encoding.UTF8.GetString(buffer, 0, read);
    }
}

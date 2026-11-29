using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace NovaClean.Service;

/// <summary>
/// Phase 5: the result of an offline investigation — the persistence
/// entries found, plain-language notes about anything that could not be
/// read (a corrupt hive is a note, never a failure of the whole run), and
/// security findings: facts about the target's own defences (Defender
/// exclusions and disable flags, WMI persistence indicators) that are
/// reported as findings, not as persistence entries.
/// </summary>
public sealed class OfflineInvestigationData
{
    public List<PersistenceEntryInfo> Entries = new();
    public List<string> Notes = new();
    public List<string> SecurityFindings = new();
}

/// <summary>
/// Phase 5: read-only forensic collection over a NON-RUNNING Windows
/// installation — a target root directory containing Windows\, Users\ and
/// ProgramData\ (a mounted disk image, a pulled drive, a VM's virtual
/// disk mounted by the host, …).
///
/// HONESTY LABELS:
///   * NOTHING on the target is ever executed, loaded as code, or loaded
///     into the live registry. Hives are parsed as files by
///     <see cref="RegistryHive"/>; scheduled tasks are parsed as XML with
///     DTDs prohibited; the WMI repository is byte-scanned, not parsed.
///   * Collection NEVER throws for missing or corrupt pieces: each source
///     degrades to a Note and the rest of the investigation continues.
///   * Target existence and classification are computed against the
///     TARGET root (a "C:\..." path inside an entry is re-rooted onto the
///     target directory), never against the live system.
///   * Offline entries are classified with an EMPTY detection set and a
///     null signer probe: attribution against scan detections and
///     Authenticode presence on the dead disk are the orchestrator's job.
///     What this layer can honestly say is location-based classification,
///     so that is all it says.
/// </summary>
public static class OfflinePersistence
{
    private const int MaxServices = 1000;
    private const int MaxTaskFiles = 500;
    private const int MaxHostsLines = 10_000;
    private const long MaxTaskXmlBytes = 16L * 1024 * 1024;
    private const long MaxWmiScanBytes = 64L * 1024 * 1024;

    private static readonly (string KeyPath, string Kind)[] SoftwareRunKeys =
    {
        (@"Microsoft\Windows\CurrentVersion\Run", "registry-run"),
        (@"Microsoft\Windows\CurrentVersion\RunOnce", "registry-run-once"),
        (@"WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "registry-run"),
        (@"WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce", "registry-run-once"),
    };

    private const string UserRunPath = @"Software\Microsoft\Windows\CurrentVersion\Run";
    private const string UserRunOncePath = @"Software\Microsoft\Windows\CurrentVersion\RunOnce";
    private const string WinlogonPath = @"Microsoft\Windows NT\CurrentVersion\Winlogon";
    private const string WindowsKeyPath = @"Microsoft\Windows NT\CurrentVersion\Windows";
    private const string IfeoPath = @"Microsoft\Windows NT\CurrentVersion\Image File Execution Options";
    private const string DefenderPath = @"Microsoft\Windows Defender";
    private const string DefenderExclusionsPath = @"Microsoft\Windows Defender\Exclusions\Paths";

    /// <summary>
    /// Cheap structural check: does <paramref name="root"/> look like the
    /// root of a Windows installation? True when the registry hive
    /// directory (Windows\System32\config) exists and holds a SYSTEM or
    /// SOFTWARE hive file. <paramref name="reason"/> explains either way.
    /// </summary>
    public static bool LooksLikeWindowsInstall(string root, out string reason)
    {
        if (string.IsNullOrWhiteSpace(root))
        {
            reason = "No target root was given.";
            return false;
        }
        string configDir = Path.Combine(root, "Windows", "System32", "config");
        bool hasSystem = File.Exists(Path.Combine(configDir, "SYSTEM"));
        bool hasSoftware = File.Exists(Path.Combine(configDir, "SOFTWARE"));
        if (Directory.Exists(configDir) && (hasSystem || hasSoftware))
        {
            string which = hasSystem && hasSoftware ? "SYSTEM and SOFTWARE" : hasSystem ? "SYSTEM" : "SOFTWARE";
            reason = $"Found the registry hive directory at {configDir} with the {which} hive file(s) present.";
            return true;
        }
        reason = $"No SYSTEM or SOFTWARE hive file was found in {configDir}; the target does not look like a Windows installation.";
        return false;
    }

    /// <summary>
    /// Collects every offline source under <paramref name="root"/>. Never
    /// throws for missing or corrupt pieces — see the class remarks.
    /// </summary>
    public static OfflineInvestigationData Collect(string root)
    {
        var data = new OfflineInvestigationData();
        if (string.IsNullOrWhiteSpace(root) || !Directory.Exists(root))
        {
            data.Notes.Add($"Target root '{root}' does not exist or is not a directory; nothing was collected.");
            return data;
        }

        Guard(data, "SOFTWARE hive", () => CollectSoftwareHive(root, data));
        Guard(data, "SYSTEM hive", () => CollectSystemHive(root, data));
        Guard(data, "scheduled tasks", () => CollectScheduledTasks(root, data));
        Guard(data, "startup folders", () => CollectStartupFolders(root, data));
        Guard(data, "per-user hives", () => CollectUserHives(root, data));
        Guard(data, "hosts file", () => CollectHostsFile(root, data));
        Guard(data, "WMI repository scan", () => ScanWmiRepository(root, data));
        return data;
    }

    /// <summary>Runs one source; any escape becomes a Note, never a throw.</summary>
    private static void Guard(OfflineInvestigationData data, string source, Action collect)
    {
        try { collect(); }
        catch (Exception ex) { data.Notes.Add($"{source} collection failed: {ex.Message}"); }
    }

    // ---- a + b: the SOFTWARE hive --------------------------------------------

    private static void CollectSoftwareHive(string root, OfflineInvestigationData data)
    {
        string hivePath = Path.Combine(root, "Windows", "System32", "config", "SOFTWARE");
        if (!File.Exists(hivePath))
        {
            data.Notes.Add("SOFTWARE hive not present in the target; registry persistence and Defender configuration were not collected.");
            return;
        }
        RegistryHive hive;
        try { hive = RegistryHive.Open(hivePath); }
        catch (Exception ex)
        {
            data.Notes.Add($"SOFTWARE hive could not be parsed: {ex.Message}");
            return;
        }

        using (hive)
        {
            Guard(data, "SOFTWARE hive Run keys", () =>
            {
                foreach ((string keyPath, string kind) in SoftwareRunKeys)
                    AddRegistryRunEntries(root, data, hive, keyPath, kind,
                        idPrefix: "offline:SOFTWARE", location: $"offline SOFTWARE hive: {keyPath}");
            });

            Guard(data, "SOFTWARE hive Winlogon/AppInit/IFEO", () =>
            {
                CollectWinlogon(root, data, hive);
                CollectAppInit(root, data, hive);
                CollectIfeo(root, data, hive);
            });

            Guard(data, "SOFTWARE hive Defender configuration", () => CollectDefenderConfig(data, hive));
        }
    }

    /// <summary>
    /// Adds one entry per string value of a Run-style key. Non-string
    /// values cannot carry a launch target and are skipped.
    /// </summary>
    private static void AddRegistryRunEntries(
        string root, OfflineInvestigationData data, RegistryHive hive,
        string keyPath, string kind, string idPrefix, string location)
    {
        HiveKey? key = hive.OpenKey(keyPath);
        if (key == null) return;
        foreach (string valueName in key.GetValueNames())
        {
            string? target = key.GetValue(valueName)?.AsString();
            if (string.IsNullOrWhiteSpace(target)) continue;
            var entry = new PersistenceEntryInfo
            {
                Id = $"{idPrefix}:{keyPath}::{valueName}",
                Kind = kind,
                Name = valueName.Length == 0 ? "(Default)" : valueName,
                Target = target,
                Location = location,
            };
            FinishEntry(root, entry);
            data.Entries.Add(entry);
        }
    }

    private static void CollectWinlogon(string root, OfflineInvestigationData data, RegistryHive hive)
    {
        HiveKey? winlogon = hive.OpenKey(WinlogonPath);
        if (winlogon == null) return;

        // The defaults are the operating system's own logon chain; they are
        // NOT findings. Only a deviation is an entry. (Userinit's stored
        // default carries a trailing comma; the comma-less spelling is the
        // same default typed by hand, so both are accepted as default.)
        AddWinlogonValue(root, data, winlogon, "Shell", "Winlogon Shell",
            value => string.Equals(value.Trim(), "explorer.exe", StringComparison.OrdinalIgnoreCase));
        AddWinlogonValue(root, data, winlogon, "Userinit", "Winlogon Userinit",
            value =>
            {
                string trimmed = value.Trim();
                return string.Equals(trimmed, @"C:\Windows\system32\userinit.exe,", StringComparison.OrdinalIgnoreCase) ||
                       string.Equals(trimmed, @"C:\Windows\system32\userinit.exe", StringComparison.OrdinalIgnoreCase);
            });
    }

    private static void AddWinlogonValue(
        string root, OfflineInvestigationData data, HiveKey winlogon,
        string valueName, string displayName, Func<string, bool> isDefault)
    {
        string? value = winlogon.GetValue(valueName)?.AsString();
        if (string.IsNullOrWhiteSpace(value) || isDefault(value)) return;
        var entry = new PersistenceEntryInfo
        {
            Id = $"offline:SOFTWARE:{WinlogonPath}::{valueName}",
            Kind = "registry-run",
            Name = displayName,
            Target = value,
            Location = $"offline SOFTWARE hive: {WinlogonPath}",
        };
        FinishEntry(root, entry);
        data.Entries.Add(entry);
    }

    private static void CollectAppInit(string root, OfflineInvestigationData data, RegistryHive hive)
    {
        string? appInit = hive.OpenKey(WindowsKeyPath)?.GetValue("AppInit_DLLs")?.AsString();
        if (string.IsNullOrWhiteSpace(appInit)) return;
        var entry = new PersistenceEntryInfo
        {
            Id = $"offline:SOFTWARE:{WindowsKeyPath}::AppInit_DLLs",
            Kind = "app-init",
            Name = "AppInit_DLLs",
            Target = appInit,
            Location = $"offline SOFTWARE hive: {WindowsKeyPath}",
        };
        FinishEntry(root, entry);
        data.Entries.Add(entry);
    }

    private static void CollectIfeo(string root, OfflineInvestigationData data, RegistryHive hive)
    {
        HiveKey? ifeo = hive.OpenKey(IfeoPath);
        if (ifeo == null) return;
        foreach (string exeName in ifeo.GetSubKeyNames())
        {
            string? debugger = ifeo.OpenSubKey(exeName)?.GetValue("Debugger")?.AsString();
            if (string.IsNullOrWhiteSpace(debugger)) continue;
            var entry = new PersistenceEntryInfo
            {
                Id = $"offline:SOFTWARE:{IfeoPath}\\{exeName}::Debugger",
                Kind = "ifeo-debugger",
                Name = exeName,
                Target = debugger,
                Location = $"offline SOFTWARE hive: {IfeoPath}\\{exeName}",
            };
            FinishEntry(root, entry);
            data.Entries.Add(entry);
        }
    }

    /// <summary>
    /// Defender configuration is reported as SecurityFindings, not entries:
    /// an exclusion or a disable flag is a fact about the target's
    /// defences, not a persistence mechanism in itself. Absence of any of
    /// these values is normal and is NOT a finding.
    /// </summary>
    private static void CollectDefenderConfig(OfflineInvestigationData data, RegistryHive hive)
    {
        HiveKey? exclusions = hive.OpenKey(DefenderExclusionsPath);
        if (exclusions != null)
        {
            // In the Exclusions\Paths key the excluded path IS the value name.
            foreach (string excludedPath in exclusions.GetValueNames())
                data.SecurityFindings.Add($"Defender exclusion present in offline SOFTWARE hive: {excludedPath}");
        }

        HiveKey? defender = hive.OpenKey(DefenderPath);
        if (defender == null) return;
        foreach (string flag in new[] { "DisableAntiSpyware", "DisableRealtimeMonitoring" })
        {
            if (defender.GetValue(flag)?.AsDword() == 1)
                data.SecurityFindings.Add(
                    $"Defender policy value {flag} is set to 1 in the offline SOFTWARE hive, disabling a Defender protection (tamper indicator).");
        }
    }

    // ---- c: the SYSTEM hive (services and drivers) -----------------------------

    private static void CollectSystemHive(string root, OfflineInvestigationData data)
    {
        string hivePath = Path.Combine(root, "Windows", "System32", "config", "SYSTEM");
        if (!File.Exists(hivePath))
        {
            data.Notes.Add("SYSTEM hive not present in the target; services and drivers were not collected.");
            return;
        }
        RegistryHive hive;
        try { hive = RegistryHive.Open(hivePath); }
        catch (Exception ex)
        {
            data.Notes.Add($"SYSTEM hive could not be parsed: {ex.Message}");
            return;
        }

        using (hive)
        {
            var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            int collected = 0;
            bool capped = false;

            // ControlSet001 is authoritative; ControlSet002 (the backup
            // control set) only contributes names 001 does not have.
            foreach (string controlSet in new[] { "ControlSet001", "ControlSet002" })
            {
                HiveKey? services = hive.OpenKey(controlSet + @"\Services");
                if (services == null) continue;
                foreach (string name in services.GetSubKeyNames())
                {
                    if (collected >= MaxServices) { capped = true; break; }
                    if (!seen.Add(name)) continue;
                    HiveKey? service = services.OpenSubKey(name);
                    if (service == null) continue;
                    string? imagePath = service.GetValue("ImagePath")?.AsString();
                    if (string.IsNullOrWhiteSpace(imagePath)) continue;

                    uint? type = service.GetValue("Type")?.AsDword();
                    // Start is read (and thereby bounds-checked by the
                    // parser) because the brief for this source names it,
                    // but the shared entry model has no field for a start
                    // type, so it is deliberately not surfaced.
                    _ = service.GetValue("Start")?.AsDword();

                    var entry = new PersistenceEntryInfo
                    {
                        Id = $"offline:service:{name}",
                        Kind = type is 1 or 2 ? "driver" : "service",
                        Name = name,
                        Target = imagePath,
                        Location = $@"offline SYSTEM hive: {controlSet}\Services\{name}",
                    };
                    FinishEntry(root, entry);
                    data.Entries.Add(entry);
                    collected++;
                }
                if (capped) break;
            }
            if (capped)
                data.Notes.Add($"Service enumeration was capped at {MaxServices} entries; additional services in the offline SYSTEM hive were not collected.");
        }
    }

    // ---- d: scheduled tasks ------------------------------------------------------

    private static void CollectScheduledTasks(string root, OfflineInvestigationData data)
    {
        string tasksDir = Path.Combine(root, "Windows", "System32", "Tasks");
        if (!Directory.Exists(tasksDir)) return;

        var files = new List<string>();
        foreach (string file in Directory.EnumerateFiles(tasksDir, "*", SearchOption.AllDirectories))
            files.Add(file);
        if (files.Count > MaxTaskFiles)
        {
            data.Notes.Add($"Scheduled task enumeration was capped at {MaxTaskFiles} files; {files.Count - MaxTaskFiles} further file(s) were not read.");
            files.RemoveRange(MaxTaskFiles, files.Count - MaxTaskFiles);
        }

        int unparsed = 0;
        foreach (string file in files)
        {
            PersistenceEntryInfo? entry = TryReadTask(root, tasksDir, file);
            if (entry == null) unparsed++;
            else data.Entries.Add(entry);
        }
        if (unparsed > 0)
            data.Notes.Add($"{unparsed} scheduled task file(s) could not be parsed as task XML and were skipped.");
    }

    /// <summary>
    /// Parses one task definition as XML (DTDs prohibited, no resolver —
    /// the file is hostile input) and extracts the first Exec action.
    /// Returns null when the file cannot be parsed or has no Exec action;
    /// the caller counts nulls as skipped files.
    /// </summary>
    private static PersistenceEntryInfo? TryReadTask(string root, string tasksDir, string file)
    {
        try
        {
            if (new FileInfo(file).Length > MaxTaskXmlBytes) return null;
            var settings = new XmlReaderSettings
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                MaxCharactersInDocument = MaxTaskXmlBytes,
            };
            XDocument doc;
            using (XmlReader reader = XmlReader.Create(file, settings))
                doc = XDocument.Load(reader);

            XElement? exec = doc.Descendants().FirstOrDefault(e => e.Name.LocalName == "Exec");
            string? command = exec?.Elements().FirstOrDefault(e => e.Name.LocalName == "Command")?.Value;
            if (string.IsNullOrWhiteSpace(command)) return null;
            string? arguments = exec?.Elements().FirstOrDefault(e => e.Name.LocalName == "Arguments")?.Value;
            string target = string.IsNullOrWhiteSpace(arguments)
                ? command.Trim()
                : command.Trim() + " " + arguments.Trim();

            string relative = Path.GetRelativePath(tasksDir, file)
                .Replace(Path.DirectorySeparatorChar, '\\')
                .Replace(Path.AltDirectorySeparatorChar, '\\');
            var entry = new PersistenceEntryInfo
            {
                Id = $"offline:task:{relative}",
                Kind = "scheduled-task",
                Name = relative,
                Target = target,
                Location = "offline scheduled tasks",
            };
            FinishEntry(root, entry);
            return entry;
        }
        catch (Exception)
        {
            return null;
        }
    }

    // ---- e: startup folders --------------------------------------------------------

    private static void CollectStartupFolders(string root, OfflineInvestigationData data)
    {
        CollectStartupDir(root, data,
            Path.Combine(root, "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));

        string usersDir = Path.Combine(root, "Users");
        if (!Directory.Exists(usersDir)) return;
        foreach (string profileDir in Directory.EnumerateDirectories(usersDir))
        {
            CollectStartupDir(root, data,
                Path.Combine(profileDir, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"));
        }
    }

    private static void CollectStartupDir(string root, OfflineInvestigationData data, string dir)
    {
        if (!Directory.Exists(dir)) return;
        foreach (string file in Directory.EnumerateFiles(dir))
        {
            // desktop.ini and friends are shell bookkeeping, not persistence.
            if (string.Equals(Path.GetExtension(file), ".ini", StringComparison.OrdinalIgnoreCase))
                continue;
            var entry = new PersistenceEntryInfo
            {
                Id = $"offline:startup:{file}",
                Kind = "startup-folder",
                Name = Path.GetFileName(file),
                Target = file,
                Location = $"offline startup folder: {dir}",
            };
            // The target IS the file itself, already rooted at the target
            // root: TargetPath is the full path verbatim (running it
            // through command-string extraction would truncate at the
            // first space in "Start Menu"), and existence is checked as-is.
            entry.TargetPath = file;
            entry.TargetExists = File.Exists(file);
            (entry.Classification, entry.Evidence) = ClassifyOffline(entry.TargetPath);
            data.Entries.Add(entry);
        }
    }

    // ---- f: per-user hives -----------------------------------------------------------

    private static void CollectUserHives(string root, OfflineInvestigationData data)
    {
        string usersDir = Path.Combine(root, "Users");
        if (!Directory.Exists(usersDir)) return;
        foreach (string profileDir in Directory.EnumerateDirectories(usersDir))
        {
            string profile = Path.GetFileName(profileDir);
            string ntuserPath = Path.Combine(profileDir, "NTUSER.DAT");
            if (!File.Exists(ntuserPath)) continue;
            RegistryHive hive;
            try { hive = RegistryHive.Open(ntuserPath); }
            catch (Exception ex)
            {
                data.Notes.Add($"NTUSER.DAT for profile {profile} could not be parsed: {ex.Message}");
                continue;
            }
            using (hive)
            {
                Guard(data, $"NTUSER.DAT Run keys for profile {profile}", () =>
                {
                    AddRegistryRunEntries(root, data, hive, UserRunPath, "registry-run",
                        idPrefix: $"offline:NTUSER:{profile}",
                        location: $"offline NTUSER.DAT hive (profile {profile}): {UserRunPath}");
                    AddRegistryRunEntries(root, data, hive, UserRunOncePath, "registry-run-once",
                        idPrefix: $"offline:NTUSER:{profile}",
                        location: $"offline NTUSER.DAT hive (profile {profile}): {UserRunOncePath}");
                });
            }
        }
    }

    // ---- g: the hosts file --------------------------------------------------------------

    private static void CollectHostsFile(string root, OfflineInvestigationData data)
    {
        string hostsPath = Path.Combine(root, "Windows", "System32", "drivers", "etc", "hosts");
        if (!File.Exists(hostsPath)) return;

        int linesRead = 0;
        foreach (string rawLine in File.ReadLines(hostsPath))
        {
            if (++linesRead > MaxHostsLines)
            {
                data.Notes.Add($"Hosts file reading was capped at {MaxHostsLines} lines; the remainder was not read.");
                break;
            }
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            int hash = line.IndexOf('#');
            string effective = hash >= 0 ? line.Substring(0, hash).Trim() : line;
            string[] tokens = effective.Split(new[] { ' ', '\t' }, StringSplitOptions.RemoveEmptyEntries);
            if (tokens.Length < 2) continue;   // an address with no hostname is not an entry

            string hostnames = string.Join(" ", tokens.Skip(1));
            var entry = new PersistenceEntryInfo
            {
                Id = $"offline:hosts:{hostnames}",
                Kind = "hosts-entry",
                Name = hostnames,
                Target = line,
                Location = "offline hosts file",
                TargetPath = "",
                TargetExists = false,
            };
            // A hosts line has no executable target to extract or locate;
            // classification runs on the empty target and honestly reports
            // "unattributed" rather than mangling the line into a path.
            (entry.Classification, entry.Evidence) = ClassifyOffline(entry.TargetPath);
            data.Entries.Add(entry);
        }
    }

    // ---- h: WMI repository indicator scan -------------------------------------------------

    /// <summary>
    /// Indicator-level scan ONLY: the WMI repository (OBJECTS.DATA) is a
    /// proprietary object store and is NOT parsed. The scan looks for the
    /// class names of the two script/command event consumers that WMI
    /// persistence abuses, in both ASCII and UTF-16LE encodings, over at
    /// most the first 64 MB. A hit is a lead to verify on the live system,
    /// never a verdict — the finding says exactly that.
    /// </summary>
    private static void ScanWmiRepository(string root, OfflineInvestigationData data)
    {
        string objectsPath = Path.Combine(root, "Windows", "System32", "wbem", "Repository", "OBJECTS.DATA");
        if (!File.Exists(objectsPath)) return;

        byte[] buffer;
        using (var stream = new FileStream(objectsPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        {
            long toRead = Math.Min(stream.Length, MaxWmiScanBytes);
            buffer = new byte[toRead];
            int read = 0;
            while (read < buffer.Length)
            {
                int chunk = stream.Read(buffer, read, buffer.Length - read);
                if (chunk <= 0) break;
                read += chunk;
            }
            if (read < buffer.Length) Array.Resize(ref buffer, read);
        }

        foreach (string pattern in new[] { "CommandLineEventConsumer", "ActiveScriptEventConsumer" })
        {
            if (ContainsBytes(buffer, Encoding.ASCII.GetBytes(pattern)) ||
                ContainsBytes(buffer, Encoding.Unicode.GetBytes(pattern)))
            {
                data.SecurityFindings.Add(
                    "WMI repository contains an event-consumer class name associated with WMI persistence (indicator-level byte scan of OBJECTS.DATA — not a repository parse; verify on the live system)");
                return;
            }
        }
    }

    private static bool ContainsBytes(byte[] haystack, byte[] needle) =>
        haystack.AsSpan().IndexOf(needle) >= 0;

    // ---- Shared finishing: target extraction, existence, classification ----------------------

    /// <summary>
    /// Fills TargetPath / TargetExists / Classification / Evidence for an
    /// entry whose Target is a command string or Windows path found on the
    /// target disk.
    /// </summary>
    private static void FinishEntry(string root, PersistenceEntryInfo entry)
    {
        entry.TargetPath = PersistenceClassification.ExtractTargetPath(entry.Target);
        entry.TargetExists = CheckTargetExists(root, entry.TargetPath);
        (entry.Classification, entry.Evidence) = ClassifyOffline(entry.TargetPath);
    }

    /// <summary>
    /// Classifies with an EMPTY detection set and a null signer probe, on
    /// purpose: offline collection is attribution-free at this layer (the
    /// orchestrator attributes entries against scan detections later, and
    /// Authenticode presence on a dead disk is likewise its job). What this
    /// layer can honestly report is location-based classification.
    /// </summary>
    private static (string Classification, string Evidence) ClassifyOffline(string targetPath) =>
        PersistenceClassification.Classify(
            targetPath,
            Array.Empty<string>(),
            fileExists: _ => false,
            signerPresent: _ => null);

    /// <summary>
    /// Existence of an entry's target ON THE TARGET DISK: an absolute
    /// Windows path ("C:\...") is re-rooted onto the target root; a
    /// relative or un-mappable target is checked as-is, exactly as the
    /// offline brief specifies.
    /// </summary>
    private static bool CheckTargetExists(string root, string targetPath)
    {
        if (string.IsNullOrWhiteSpace(targetPath)) return false;
        try { return File.Exists(MapToTargetRoot(root, targetPath)); }
        catch (Exception) { return false; }
    }

    /// <summary>
    /// Maps an absolute Windows path from the target installation onto the
    /// target root directory. Handles drive-letter paths, %SystemRoot% /
    /// %windir% spellings, the \SystemRoot NT prefix, and System32-relative
    /// service ImagePaths. Anything else is returned unchanged.
    /// </summary>
    internal static string MapToTargetRoot(string root, string windowsPath)
    {
        string p = windowsPath.Trim();
        if (p.Length >= 3 && char.IsLetter(p[0]) && p[1] == ':' && (p[2] == '\\' || p[2] == '/'))
            return CombineUnder(root, p.Substring(3));
        if (p.StartsWith("%SystemRoot%", StringComparison.OrdinalIgnoreCase))
            return CombineUnder(root, "Windows" + p.Substring("%SystemRoot%".Length));
        if (p.StartsWith("%windir%", StringComparison.OrdinalIgnoreCase))
            return CombineUnder(root, "Windows" + p.Substring("%windir%".Length));
        if (p.StartsWith(@"\SystemRoot\", StringComparison.OrdinalIgnoreCase) ||
            p.StartsWith(@"\SystemRoot/", StringComparison.OrdinalIgnoreCase))
            return CombineUnder(root, @"Windows\" + p.Substring(@"\SystemRoot\".Length));
        if (p.StartsWith(@"\System32\", StringComparison.OrdinalIgnoreCase))
            return CombineUnder(root, @"Windows\" + p.Substring(1));
        if (p.StartsWith(@"System32\", StringComparison.OrdinalIgnoreCase))
            return CombineUnder(root, @"Windows\" + p);
        return p;
    }

    private static string CombineUnder(string root, string relative)
    {
        string rel = relative
            .Replace('\\', Path.DirectorySeparatorChar)
            .Replace('/', Path.DirectorySeparatorChar)
            .TrimStart(Path.DirectorySeparatorChar);
        return Path.Combine(root, rel);
    }
}

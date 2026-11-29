using System.Diagnostics;
using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NovaClean.Service;

namespace NovaClean.Recovery;

/// <summary>
/// NOVA Clean Recovery — the trusted offline remediation tool (Phase 5).
///
/// Design rules, enforced in code:
///  * It NEVER executes anything from the target system. Target files are
///    read as data only (scanned, hashed, parsed).
///  * Before scanning or remediating, it verifies ITS OWN components
///    (engine binary, itself, the service assembly) against
///    recovery-manifest.txt — SHA-256 values generated at build time from
///    the exact payload that shipped. Any mismatch: refusal, exit 3.
///  * Offline registry hives are READ-ONLY (the parser cannot write), so
///    registry persistence found offline becomes a pending-boot proposal
///    for the booted system to re-verify with fresh owner consent — this
///    tool never pretends otherwise.
///  * Destructive action requires --confirm &lt;sha256&gt; equal to the
///    threat file's CURRENT hash: the operator authorizes specific bytes
///    they reviewed, exactly like the installed product's plan gate.
///  * Files are quarantined into the target's own NovaCleanRecovery
///    store (hash-verified), never deleted.
///
/// Commands:
///   verify-components [--dir &lt;installRoot&gt;]
///   scan        --target &lt;root&gt; [--defs &lt;defsDir&gt;]
///   investigate --target &lt;root&gt;
///   plan        --target &lt;root&gt; --threat &lt;windowsPath&gt; [--defs &lt;defsDir&gt;]
///   execute     --target &lt;root&gt; --threat &lt;windowsPath&gt; --confirm &lt;sha256&gt; [--defs &lt;defsDir&gt;]
/// Exit codes: 0 ok · 2 refused/invalid · 3 component verification failed.
/// </summary>
internal static class Program
{
    private static int Main(string[] args)
    {
        Console.OutputEncoding = Encoding.UTF8;
        if (args.Length == 0 || args[0] is "--help" or "-h" or "help")
        {
            PrintUsage();
            return args.Length == 0 ? 2 : 0;
        }
        string command = args[0].ToLowerInvariant();
        var opts = ParseOptions(args.Skip(1).ToArray());
        try
        {
            return command switch
            {
                "verify-components" => VerifyComponents(opts),
                "scan" => Scan(opts, execute: false),
                "investigate" => Investigate(opts),
                "plan" => Plan(opts),
                "execute" => Execute(opts),
                _ => Unknown(command)
            };
        }
        catch (Exception ex)
        {
            Console.Error.WriteLine("error: " + ex.Message);
            return 2;
        }
    }

    private static int Unknown(string command)
    {
        Console.Error.WriteLine("error: unknown command '" + command + "'.");
        PrintUsage();
        return 2;
    }

    private static void PrintUsage()
    {
        Console.WriteLine("NOVA Clean Recovery 0.7.0 — trusted offline remediation (Alpha, unsigned development build)");
        Console.WriteLine("  verify-components [--dir <installRoot>]");
        Console.WriteLine("  scan        --target <root> [--defs <defsDir>]");
        Console.WriteLine("  investigate --target <root>");
        Console.WriteLine("  plan        --target <root> --threat <windowsPath> [--defs <defsDir>]");
        Console.WriteLine("  execute     --target <root> --threat <windowsPath> --confirm <sha256> [--defs <defsDir>]");
    }

    private static Dictionary<string, string> ParseOptions(string[] args)
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        for (int i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--", StringComparison.Ordinal)) continue;
            string key = args[i].Substring(2);
            string value = (i + 1 < args.Length && !args[i + 1].StartsWith("--", StringComparison.Ordinal)) ? args[++i] : "true";
            map[key] = value;
        }
        return map;
    }

    private static string InstallRoot(Dictionary<string, string> opts)
    {
        if (opts.TryGetValue("dir", out string? dir) && !string.IsNullOrWhiteSpace(dir)) return Path.GetFullPath(dir);
        // This exe lives in <installRoot>\recovery.
        string? parent = Directory.GetParent(AppContext.BaseDirectory.TrimEnd(Path.DirectorySeparatorChar))?.FullName;
        return parent ?? AppContext.BaseDirectory;
    }

    private static string EnginePath(string installRoot) =>
        Path.Combine(installRoot, "service", "engine", "nova-clean-engine.exe");

    private static string? DefsDir(Dictionary<string, string> opts, string installRoot)
    {
        if (opts.TryGetValue("defs", out string? d) && !string.IsNullOrWhiteSpace(d)) return d;
        // Installed layout keeps the live definitions under ProgramData;
        // recovery media can carry a definitions folder next to the tool.
        string local = Path.Combine(installRoot, "recovery", "definitions");
        if (File.Exists(Path.Combine(local, "defs.db"))) return local;
        string programData = Path.Combine(
            Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "NovaClean", "definitions");
        if (File.Exists(Path.Combine(programData, "defs.db"))) return programData;
        return null;
    }

    // ---------------- verify-components ----------------

    private static int VerifyComponents(Dictionary<string, string> opts)
    {
        string root = InstallRoot(opts);
        int rc = VerifyComponentsAt(root, out string report);
        Console.Write(report);
        return rc;
    }

    /// <summary>Verifies every file listed in recovery\recovery-manifest.txt
    /// under <paramref name="installRoot"/>. Returns 0 only when the manifest
    /// exists, parses, and every entry matches its current bytes.</summary>
    public static int VerifyComponentsAt(string installRoot, out string report)
    {
        var sb = new StringBuilder();
        string manifestPath = Path.Combine(installRoot, "recovery", "recovery-manifest.txt");
        if (!File.Exists(manifestPath))
        {
            report = "component verification FAILED: recovery-manifest.txt not found at " + manifestPath + "\n";
            return 3;
        }
        int checkedCount = 0, failures = 0;
        foreach (string rawLine in File.ReadAllLines(manifestPath))
        {
            string line = rawLine.Trim();
            if (line.Length == 0 || line.StartsWith("#", StringComparison.Ordinal)) continue;
            int sep = line.IndexOf("  ", StringComparison.Ordinal);
            if (sep < 64) { sb.AppendLine("component verification FAILED: malformed manifest line: " + line); failures++; continue; }
            string expected = line.Substring(0, sep).Trim();
            string rel = line.Substring(sep + 2).Trim().Replace('/', Path.DirectorySeparatorChar);
            string path = Path.Combine(installRoot, rel);
            checkedCount++;
            if (!File.Exists(path)) { sb.AppendLine("MISSING    " + rel); failures++; continue; }
            string actual = HashFile(path);
            if (string.Equals(actual, expected, StringComparison.OrdinalIgnoreCase))
                sb.AppendLine("ok         " + rel + "  sha256=" + actual);
            else
            {
                sb.AppendLine("MISMATCH   " + rel + "  expected " + expected + " actual " + actual);
                failures++;
            }
        }
        if (checkedCount == 0) { sb.AppendLine("component verification FAILED: manifest lists no components."); failures++; }
        sb.AppendLine(failures == 0
            ? "component verification: OK (" + checkedCount + " component(s) match the shipped manifest)"
            : "component verification: FAILED (" + failures + " problem(s)) — DO NOT TRUST THIS RECOVERY COPY");
        report = sb.ToString();
        return failures == 0 ? 0 : 3;
    }

    private static string HashFile(string path)
    {
        using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }

    /// <summary>The same entry-identity binding the installed service's
    /// plan gate uses: SHA-256 of id + "\n" + target + "\n" + location.
    /// Pending-boot proposals written here carry it so the booted system
    /// can re-verify each entry against the live system.</summary>
    private static string EntryIdentityHash(string id, string target, string location) =>
        Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(id + "\n" + target + "\n" + location))).ToLowerInvariant();

    // ---------------- engine session ----------------

    private sealed class EngineSession : IDisposable
    {
        private readonly Process _process;
        public EngineSession(string enginePath, string? defsDir)
        {
            var psi = new ProcessStartInfo
            {
                FileName = enginePath,
                UseShellExecute = false,
                RedirectStandardInput = true,
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                CreateNoWindow = true
            };
            psi.ArgumentList.Add("serve");
            if (defsDir != null) { psi.ArgumentList.Add("--defs-dir"); psi.ArgumentList.Add(defsDir); }
            _process = Process.Start(psi) ?? throw new InvalidOperationException("Could not start the engine at " + enginePath);
        }

        public JsonElement Send(string line)
        {
            _process.StandardInput.WriteLine(line);
            _process.StandardInput.Flush();
            string? response = _process.StandardOutput.ReadLine();
            if (response == null) throw new InvalidOperationException("The engine session ended unexpectedly.");
            using var doc = JsonDocument.Parse(response);
            return doc.RootElement.Clone();
        }

        public void Dispose()
        {
            try { _process.StandardInput.WriteLine("quit"); _process.StandardInput.Flush(); } catch (Exception) { }
            try { if (!_process.WaitForExit(3000)) _process.Kill(); } catch (Exception) { }
            _process.Dispose();
        }
    }

    private static EngineSession OpenVerifiedEngine(Dictionary<string, string> opts, out string? defsDir)
    {
        string root = InstallRoot(opts);
        int rc = VerifyComponentsAt(root, out string report);
        Console.Write(report);
        if (rc != 0) throw new InvalidOperationException("Component verification failed — refusing to run an unverified recovery environment.");
        string engine = EnginePath(root);
        if (!File.Exists(engine)) throw new InvalidOperationException("Engine binary not found at " + engine);
        defsDir = DefsDir(opts, root);
        return new EngineSession(engine, defsDir);
    }

    // ---------------- scan ----------------

    private sealed class OfflineScanOutcome
    {
        public List<(string WindowsPath, string Name, string Classification)> Detections { get; } = new();
        public int Scanned, Errors, SkippedReparse;
    }

    private static OfflineScanOutcome RunOfflineScan(EngineSession engine, string targetRoot)
    {
        var outcome = new OfflineScanOutcome();
        string storeDir = Path.Combine(targetRoot, "NovaCleanRecovery");
        foreach (string file in EnumerateTargetFiles(targetRoot, storeDir, outcome))
        {
            JsonElement result;
            try
            {
                result = engine.Send("scan-file " + file);
            }
            catch (Exception)
            {
                outcome.Errors++;
                continue;
            }
            outcome.Scanned++;
            string verdict = result.TryGetProperty("verdict", out var v) ? v.GetString() ?? "" : "";
            if (verdict is "malicious" or "suspicious" or "pua")
            {
                string name = result.TryGetProperty("threatName", out var t) ? t.GetString() ?? verdict : verdict;
                outcome.Detections.Add((OfflineRemediation.MapToWindowsPath(targetRoot, file), name,
                    verdict == "pua" ? "pua" : verdict == "malicious" ? "confirmed" : "heuristic"));
            }
        }
        return outcome;
    }

    private static IEnumerable<string> EnumerateTargetFiles(string root, string storeDir, OfflineScanOutcome outcome)
    {
        var stack = new Stack<string>();
        stack.Push(root);
        while (stack.Count > 0)
        {
            string dir = stack.Pop();
            string[] entries;
            try { entries = Directory.GetFileSystemEntries(dir); } catch (Exception) { outcome.Errors++; continue; }
            foreach (string entry in entries)
            {
                FileAttributes attrs;
                try { attrs = File.GetAttributes(entry); } catch (Exception) { outcome.Errors++; continue; }
                if ((attrs & FileAttributes.ReparsePoint) != 0) { outcome.SkippedReparse++; continue; }
                if ((attrs & FileAttributes.Directory) != 0)
                {
                    if (!entry.Equals(storeDir, StringComparison.OrdinalIgnoreCase)) stack.Push(entry);
                }
                else yield return entry;
            }
        }
    }

    private static int Scan(Dictionary<string, string> opts, bool execute)
    {
        string target = RequireTarget(opts);
        using var engine = OpenVerifiedEngine(opts, out _);
        var outcome = RunOfflineScan(engine, target);
        Console.WriteLine("offline scan of " + target + ": scanned " + outcome.Scanned +
            ", errors " + outcome.Errors + ", reparse points skipped " + outcome.SkippedReparse +
            ", detections " + outcome.Detections.Count);
        foreach (var d in outcome.Detections)
            Console.WriteLine("  DETECTED [" + d.Classification + "] " + d.Name + "  " + d.WindowsPath);
        Console.WriteLine(outcome.Errors > 0
            ? "coverage: partial — some files could not be read; 'clean' is NOT claimed for unread content."
            : "coverage: complete for the enumerated set (reparse points are never followed).");
        return 0;
    }

    // ---------------- investigate ----------------

    private static int Investigate(Dictionary<string, string> opts)
    {
        string target = RequireTarget(opts);
        if (!OfflinePersistence.LooksLikeWindowsInstall(target, out string reason))
        {
            Console.WriteLine("target does not look like a Windows installation: " + reason);
            return 2;
        }
        var data = OfflinePersistence.Collect(target);
        Console.WriteLine("offline investigation of " + target + ": " + data.Entries.Count + " persistence entrie(s)");
        foreach (var e in data.Entries)
            Console.WriteLine("  [" + e.Classification + "] " + e.Kind + "  " + e.Name + " -> " + e.Target + "\n      " + e.Evidence);
        foreach (string finding in data.SecurityFindings) Console.WriteLine("  SECURITY: " + finding);
        foreach (string note in data.Notes) Console.WriteLine("  note: " + note);
        return 0;
    }

    // ---------------- plan / execute ----------------

    private static (OfflineScanOutcome Scan, OfflineInvestigationData Data, JsonElement Trace) BuildTrace(
        Dictionary<string, string> opts, string target, string threatWindowsPath)
    {
        using var engine = OpenVerifiedEngine(opts, out _);
        var scan = RunOfflineScan(engine, target);
        var matches = scan.Detections.Where(d => d.WindowsPath.Equals(threatWindowsPath, StringComparison.OrdinalIgnoreCase)).ToList();
        if (matches.Count == 0)
            throw new InvalidOperationException("The offline scan did not detect '" + threatWindowsPath + "' on this target. Nothing to plan.");
        if (matches[0].Classification != "confirmed")
            throw new InvalidOperationException("Refused: '" + threatWindowsPath + "' is classified '" + matches[0].Classification +
                "', not a confirmed detection. Non-confirmed detections are never auto-remediated — use the installed product's quarantine + owner-confirm path.");
        string name = matches[0].Name;
        var threatFiles = scan.Detections.Where(d => d.Name == name).Select(d => d.WindowsPath).Distinct(StringComparer.OrdinalIgnoreCase).ToList();
        var data = OfflinePersistence.Collect(target);
        var payload = new Dictionary<string, object?>
        {
            ["threat"] = new Dictionary<string, object?>
            {
                ["name"] = name,
                ["classification"] = "malware", // the engine's confirmed-detection vocabulary (snapshot.rs): "malware" is confirmed; anything else is not
                ["files"] = threatFiles,
                ["processes"] = new List<string>(),
                ["settings"] = new List<object>()
            },
            ["snapshot"] = new Dictionary<string, object?>
            {
                ["persistence"] = data.Entries.Select(e => new Dictionary<string, object?>
                {
                    ["id"] = e.Id, ["kind"] = e.Kind, ["name"] = e.Name, ["target"] = e.Target, ["location"] = e.Location
                }).ToList(),
                ["settings"] = new List<object>(),
                ["files"] = threatFiles,
                ["processes"] = new List<string>()
            }
        };
        string json = JsonSerializer.Serialize(payload);
        var trace = engine.Send("remediation-trace " + json);
        return (scan, data, trace);
    }

    private static int Plan(Dictionary<string, string> opts)
    {
        string target = RequireTarget(opts);
        string threat = Require(opts, "threat");
        var (_, _, trace) = BuildTrace(opts, target, threat);
        PrintTrace(trace);
        bool executable = trace.TryGetProperty("executable", out var ex) && ex.GetBoolean();
        return executable ? 0 : 2;
    }

    private static void PrintTrace(JsonElement trace)
    {
        if (trace.TryGetProperty("refusal", out var refusal) && refusal.ValueKind == JsonValueKind.String)
            Console.WriteLine("plan REFUSED by the engine: " + refusal.GetString());
        if (trace.TryGetProperty("trace", out var t))
        {
            Console.WriteLine("trace map: files " + CountOf(t, "files") + ", persistence " + CountOf(t, "persistence") +
                ", unattributed-suspicious " + CountOf(t, "unattributedSuspicious"));
        }
        if (trace.TryGetProperty("plan", out var plan) && plan.ValueKind == JsonValueKind.Array)
        {
            Console.WriteLine("proposed plan (" + plan.GetArrayLength() + " step(s)):");
            foreach (var step in plan.EnumerateArray())
            {
                string type = step.TryGetProperty("step", out var ty) ? ty.GetString() ?? "" : "";
                string detail = type switch
                {
                    "quarantine-file" => step.GetProperty("path").GetString() ?? "",
                    "remove-persistence" => (step.GetProperty("entry").GetProperty("name").GetString() ?? "") +
                        " (" + (step.GetProperty("entry").GetProperty("kind").GetString() ?? "") + ")",
                    _ => type
                };
                Console.WriteLine("  - " + type + "  " + detail);
            }
        }
    }

    private static int CountOf(JsonElement obj, string prop) =>
        obj.TryGetProperty(prop, out var v) && v.ValueKind == JsonValueKind.Array ? v.GetArrayLength() : 0;

    private static int Execute(Dictionary<string, string> opts)
    {
        string target = RequireTarget(opts);
        string threat = Require(opts, "threat");
        string confirm = Require(opts, "confirm").ToLowerInvariant();

        string? targetFile = OfflineRemediation.MapToTargetRoot(target, threat);
        if (targetFile == null || !File.Exists(targetFile))
        {
            Console.Error.WriteLine("error: threat file not present on the target at " + targetFile);
            return 2;
        }
        string currentHash = HashFile(targetFile);
        if (!string.Equals(currentHash, confirm, StringComparison.OrdinalIgnoreCase))
        {
            Console.Error.WriteLine("error: --confirm does not match the threat file's current SHA-256 (" + currentHash +
                "). The operator must authorize the exact bytes reviewed. Nothing was changed.");
            return 2;
        }

        var (scan, data, trace) = BuildTrace(opts, target, threat);
        PrintTrace(trace);
        if (!(trace.TryGetProperty("executable", out var ex) && ex.GetBoolean()))
        {
            Console.Error.WriteLine("The engine refused this plan. Nothing was changed.");
            return 2;
        }
        string threatName = scan.Detections.First(d => d.WindowsPath.Equals(threat, StringComparison.OrdinalIgnoreCase)).Name;

        var results = new List<string>();
        var pending = new List<OfflineRemediation.PendingBootEntry>();
        bool anyFailed = false;
        foreach (var step in trace.GetProperty("plan").EnumerateArray())
        {
            string type = step.TryGetProperty("step", out var ty) ? ty.GetString() ?? "" : "";
            switch (type)
            {
                case "quarantine-file":
                {
                    string winPath = step.GetProperty("path").GetString() ?? "";
                    string? local = OfflineRemediation.MapToTargetRoot(target, winPath);
                    if (local == null) { anyFailed = true; results.Add("FAILED quarantine " + winPath + ": not an absolute Windows path."); break; }
                    try
                    {
                        var item = OfflineRemediation.QuarantineFile(target, local, "Recovery-tool remediation of '" + threatName + "' (operator-confirmed hash).");
                        results.Add("quarantined " + winPath + " (id " + item.Id + ", sha256 " + item.Sha256 + ")");
                    }
                    catch (Exception e) { anyFailed = true; results.Add("FAILED quarantine " + winPath + ": " + e.Message); }
                    break;
                }
                case "remove-persistence":
                {
                    var entryEl = step.GetProperty("entry");
                    string kind = entryEl.GetProperty("kind").GetString() ?? "";
                    string entryId = entryEl.GetProperty("id").GetString() ?? "";
                    var entry = data.Entries.FirstOrDefault(e => e.Id == entryId);
                    if (entry == null) { anyFailed = true; results.Add("FAILED persistence " + entryId + ": entry no longer present."); break; }
                    if (kind == "scheduled-task")
                    {
                        string? local = OfflineRemediation.MapToTargetRoot(target, entry.Location);
                        if (local == null) { anyFailed = true; results.Add("FAILED task " + entry.Name + ": location is not an absolute Windows path."); break; }
                        try
                        {
                            var item = OfflineRemediation.QuarantineFile(target, local, "Scheduled-task file attributed to '" + threatName + "'.");
                            results.Add("task file quarantined: " + entry.Name + " (id " + item.Id + ")");
                        }
                        catch (Exception e) { anyFailed = true; results.Add("FAILED task " + entry.Name + ": " + e.Message); }
                    }
                    else if (kind == "startup-folder")
                    {
                        string? local = OfflineRemediation.MapToTargetRoot(target, entry.TargetPath.Length > 0 ? entry.TargetPath : entry.Location);
                        if (local == null) { anyFailed = true; results.Add("FAILED startup " + entry.Name + ": path is not an absolute Windows path."); break; }
                        try
                        {
                            var item = OfflineRemediation.QuarantineFile(target, local, "Startup file attributed to '" + threatName + "'.");
                            results.Add("startup file quarantined: " + entry.Name + " (id " + item.Id + ")");
                        }
                        catch (Exception e) { anyFailed = true; results.Add("FAILED startup " + entry.Name + ": " + e.Message); }
                    }
                    else
                    {
                        // Registry-backed persistence cannot be edited
                        // offline (hives are read-only here BY DESIGN):
                        // it becomes a pending-boot proposal only, bound
                        // by the same identity hash the live plan gate uses.
                        pending.Add(new OfflineRemediation.PendingBootEntry
                        {
                            Id = entry.Id, Kind = entry.Kind, Name = entry.Name,
                            Target = entry.Target, Location = entry.Location,
                            TargetHash = EntryIdentityHash(entry.Id, entry.Target, entry.Location)
                        });
                        results.Add("pending-boot proposal recorded: " + entry.Kind + " " + entry.Name +
                            " (the booted system must re-verify and obtain fresh owner consent)");
                    }
                    break;
                }
                case "verify-clean":
                    break; // runs below
                default:
                    results.Add("skipped offline (not applicable to an offline target): " + type);
                    break;
            }
        }
        if (pending.Count > 0) OfflineRemediation.AddPendingBootEntries(target, threatName, pending);
        foreach (string r in results) Console.WriteLine("  " + r);

        // Post-clean verification: rescan + engine trace recount.
        using var engine = OpenVerifiedEngine(opts, out _);
        var rescan = RunOfflineScan(engine, target);
        bool stillDetected = rescan.Detections.Any(d => d.Name == threatName);
        var dataAfter = OfflinePersistence.Collect(target);
        var threatFilesAfter = scan.Detections.Where(d => d.Name == threatName).Select(d => d.WindowsPath).ToList();
        var verifyPayload = new Dictionary<string, object?>
        {
            ["threat"] = new Dictionary<string, object?>
            {
                ["name"] = threatName, ["classification"] = "malware", // the engine's confirmed-detection vocabulary (snapshot.rs): "malware" is confirmed; anything else is not
                ["files"] = threatFilesAfter, ["processes"] = new List<string>(), ["settings"] = new List<object>()
            },
            ["snapshot"] = new Dictionary<string, object?>
            {
                ["persistence"] = dataAfter.Entries.Select(e => new Dictionary<string, object?>
                {
                    ["id"] = e.Id, ["kind"] = e.Kind, ["name"] = e.Name, ["target"] = e.Target, ["location"] = e.Location
                }).ToList(),
                ["settings"] = new List<object>(),
                ["files"] = threatFilesAfter.Where(p => File.Exists(OfflineRemediation.MapToTargetRoot(target, p))).ToList(),
                ["processes"] = new List<string>()
            }
        };
        var verify = engine.Send("remediation-verify " + JsonSerializer.Serialize(verifyPayload));
        int traces = verify.TryGetProperty("tracesRemaining", out var tr) ? tr.GetInt32() : -1;
        int integrityFailures = OfflineRemediation.VerifyQuarantineIntegrity(target).Failed;
        string state =
            anyFailed || traces > 0 || stillDetected ? "partially-remediated" :
            pending.Count > 0 ? "remediated-unverified" :
            integrityFailures > 0 ? "remediated-unverified" :
            "remediated-verified";
        if (pending.Count > 0 && (anyFailed || traces > 0 || stillDetected)) state = "partially-remediated";
        Console.WriteLine("verification: " + state + " — traces remaining: " + traces +
            ", threat still detected on rescan: " + stillDetected +
            ", quarantine integrity failures: " + integrityFailures +
            ", pending-boot actions: " + pending.Count);
        Console.WriteLine("Rollback: files are preserved in " + Path.Combine(target, "NovaCleanRecovery") +
            " (quarantine-index.json). Restore is an explicit, separate decision — nothing was deleted.");
        return 0;
    }

    // ---------------- helpers ----------------

    private static string RequireTarget(Dictionary<string, string> opts)
    {
        string target = Require(opts, "target");
        string full = Path.GetFullPath(target);
        if (!OfflinePersistence.LooksLikeWindowsInstall(full, out string reason))
            throw new InvalidOperationException("Target does not look like a Windows installation: " + reason);
        return full;
    }

    private static string Require(Dictionary<string, string> opts, string key)
    {
        if (!opts.TryGetValue(key, out string? value) || string.IsNullOrWhiteSpace(value))
            throw new InvalidOperationException("Missing required --" + key + " option.");
        return value;
    }
}

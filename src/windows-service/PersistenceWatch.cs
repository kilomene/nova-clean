using Microsoft.Win32;

namespace NovaClean.Service;

/// <summary>
/// Phase 4 §1: the STARTUP/PERSISTENCE layer of the layered monitor.
/// The folder watcher covers startup FOLDERS; the registry Run / RunOnce
/// keys are the other classic persistence surface, and a folder watcher
/// cannot see them. This watch polls the Run and RunOnce values of the
/// machine hive (including the WOW6432Node view) and of every loaded
/// user hive every 60 seconds, diffs against the previous snapshot, and
/// reports additions/changes. A changed entry's target executable is
/// extracted and handed to the caller for an on-sight engine scan.
///
/// REPORT-ONLY by design: the watch never edits the registry and never
/// quarantines a persistence target on its own — persistence entries
/// frequently belong to legitimate software, and removing one is a
/// remediation decision (Phase 3's probe reports the same areas on scan;
/// removal belongs to an approved plan, not a watcher).
/// </summary>
public static class PersistenceWatch
{
    public sealed class Change
    {
        public string Location { get; set; } = "";  // e.g. HKLM\...\Run :: ValueName
        public string? OldValue { get; set; }
        public string? NewValue { get; set; }
        public string? TargetPath { get; set; }
    }

    private const string RunPath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\Run";
    private const string RunOncePath = @"SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce";
    private const string WowRunPath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run";
    private const string WowRunOncePath = @"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce";

    /// <summary>Takes a snapshot: "LOCATION :: value-name" → raw command string.</summary>
    public static Dictionary<string, string> Snapshot()
    {
        var map = new Dictionary<string, string>(StringComparer.OrdinalIgnoreCase);
        ReadRunKey(map, Registry.LocalMachine, "HKLM", RunPath);
        ReadRunKey(map, Registry.LocalMachine, "HKLM", RunOncePath);
        ReadRunKey(map, Registry.LocalMachine, "HKLM", WowRunPath);
        ReadRunKey(map, Registry.LocalMachine, "HKLM", WowRunOncePath);
        try
        {
            foreach (string sid in Registry.Users.GetSubKeyNames())
            {
                // Only real user hives (S-1-5-21-…) that are actually loaded.
                if (!sid.StartsWith("S-1-5-21-", StringComparison.OrdinalIgnoreCase)) continue;
                if (sid.EndsWith("_Classes", StringComparison.OrdinalIgnoreCase)) continue;
                using RegistryKey? userKey = Registry.Users.OpenSubKey(sid);
                if (userKey == null) continue;
                ReadRunKey(map, userKey, "HKU\\" + sid, RunPath);
                ReadRunKey(map, userKey, "HKU\\" + sid, RunOncePath);
            }
        }
        catch (Exception) { /* hive enumeration is best-effort; the diff still covers what was read */ }
        return map;
    }

    private static void ReadRunKey(Dictionary<string, string> map, RegistryKey hive, string hiveName, string path)
    {
        try
        {
            using RegistryKey? key = hive.OpenSubKey(path);
            if (key == null) return;
            foreach (string name in key.GetValueNames())
            {
                object? value = key.GetValue(name, null, RegistryValueOptions.DoNotExpandEnvironmentNames);
                if (value is string s)
                    map[hiveName + "\\" + path + " :: " + name] = s;
            }
        }
        catch (Exception) { }
    }

    /// <summary>The pure diff: additions and value changes (removals are
    /// reported too, with NewValue null). Sorted by location for stable tests.</summary>
    public static Change[] Diff(Dictionary<string, string> before, Dictionary<string, string> after)
    {
        var changes = new List<Change>();
        foreach (var pair in after)
        {
            if (!before.TryGetValue(pair.Key, out string? old))
            {
                changes.Add(new Change { Location = pair.Key, OldValue = null, NewValue = pair.Value, TargetPath = ExtractTargetPath(pair.Value) });
            }
            else if (!string.Equals(old, pair.Value, StringComparison.Ordinal))
            {
                changes.Add(new Change { Location = pair.Key, OldValue = old, NewValue = pair.Value, TargetPath = ExtractTargetPath(pair.Value) });
            }
        }
        foreach (var pair in before)
        {
            if (!after.ContainsKey(pair.Key))
                changes.Add(new Change { Location = pair.Key, OldValue = pair.Value, NewValue = null, TargetPath = null });
        }
        changes.Sort((a, b) => string.Compare(a.Location, b.Location, StringComparison.OrdinalIgnoreCase));
        return changes.ToArray();
    }

    /// <summary>
    /// Extracts the executable path from a Run-value command string:
    /// a quoted first token, or the first whitespace-delimited token,
    /// with environment variables expanded. Returns null when the result
    /// is not an absolute path (e.g. a bare program name resolved via PATH
    /// — reported, not guessed).
    /// </summary>
    public static string? ExtractTargetPath(string? command)
    {
        if (string.IsNullOrWhiteSpace(command)) return null;
        string cmd = command.Trim();
        string token;
        if (cmd.StartsWith("\""))
        {
            int close = cmd.IndexOf('"', 1);
            if (close <= 1) return null;
            token = cmd.Substring(1, close - 1);
        }
        else
        {
            int space = cmd.IndexOfAny(new[] { ' ', '\t' });
            token = space > 0 ? cmd.Substring(0, space) : cmd;
            // An unquoted path may itself contain spaces (C:\Program Files\…):
            // when the first token is not an existing file but a longer
            // prefix ending in a known executable extension is, prefer it.
            if (!File.Exists(Environment.ExpandEnvironmentVariables(token)))
            {
                int exe = cmd.IndexOf(".exe", StringComparison.OrdinalIgnoreCase);
                if (exe > 0) token = cmd.Substring(0, exe + 4);
            }
        }
        string expanded = Environment.ExpandEnvironmentVariables(token).Trim();
        return Path.IsPathFullyQualified(expanded) ? expanded : null;
    }
}

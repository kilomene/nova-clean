namespace NovaClean.Service;

/// <summary>
/// Phase 5: one persistence entry in the shared model used by the live
/// persistence watch (Phase 4) and by offline investigation of a
/// non-running Windows installation. Plain data — every field is a string
/// or a bool so the model serialises trivially and can be produced by any
/// collector without behaviour attached.
///
/// Kind uses the engine's kind strings: registry-run, registry-run-once,
/// startup-folder, scheduled-task, service, driver, wmi-subscription,
/// ifeo-debugger, app-init, shell-extension, browser-extension,
/// hosts-entry, proxy-setting, dns-setting, firewall-rule,
/// defender-exclusion.
/// </summary>
public sealed class PersistenceEntryInfo
{
    /// <summary>Stable, source-qualified identifier, e.g. "offline:SOFTWARE:Microsoft\...\Run::Evil".</summary>
    public string Id = "";
    /// <summary>One of the engine's persistence kind strings (see class remarks).</summary>
    public string Kind = "";
    /// <summary>Display name: the value name, service name, task name, hostname, …</summary>
    public string Name = "";
    /// <summary>The raw target as found: a command string, a file path, a hosts line, …</summary>
    public string Target = "";
    /// <summary>Where the entry was found, in human terms ("offline SOFTWARE hive: …").</summary>
    public string Location = "";
    /// <summary>The executable path extracted from <see cref="Target"/> (see PersistenceClassification.ExtractTargetPath).</summary>
    public string TargetPath = "";
    /// <summary>Whether the target exists — for offline entries, on the TARGET disk, never on the live system.</summary>
    public bool TargetExists;
    /// <summary>attributed-to-detection | suspicious-location | known-system-location | unattributed.</summary>
    public string Classification = "";
    /// <summary>One plain sentence naming the deciding fact behind the classification.</summary>
    public string Evidence = "";
}

/// <summary>
/// Phase 5: pure, I/O-free classification of a persistence entry's target,
/// shared by the live watch and offline collection. Everything the
/// classifier needs from the outside world arrives through delegates, so
/// the logic is unit-testable without touching a disk.
///
/// Classification precedence (first match wins):
///   1. attributed-to-detection — the target IS one of the detection paths
///      (exact, case-insensitive). Registry values usually carry the full
///      path, so exact match is the primary attribution. A weaker
///      filename-only match also attributes, but ONLY when the detection
///      itself sits in a user-writable directory (the classic dropper
///      pattern: same payload name, re-dropped elsewhere), and the
///      evidence says plainly that the match is filename-level.
///   2. suspicious-location — an executable/script in a user-writable
///      location (Temp, AppData, Downloads, Public, %TEMP%/%APPDATA%).
///   3. known-system-location — under \Windows\ or \Program Files.
///   4. unattributed — none of the above can be said.
/// </summary>
public static class PersistenceClassification
{
    private static readonly string[] ExecutableExtensions =
        { ".exe", ".dll", ".com", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".js" };

    private static readonly string[] SuspiciousExtensions =
        { ".exe", ".dll", ".ps1", ".bat", ".cmd", ".vbs", ".js", ".scr", ".com" };

    /// <summary>
    /// Classifies <paramref name="targetPath"/>. <paramref name="fileExists"/>
    /// is part of the contract for callers layering richer verdicts on top;
    /// the classification itself is purely locational/attributional, so it
    /// is accepted but not consulted. <paramref name="signerPresent"/>
    /// returns true/false when the caller could determine Authenticode
    /// presence, or null when it could not (offline collection passes null:
    /// signature presence on a dead disk is the orchestrator's job, and a
    /// presence answer here would be a guess). Presence is reported as
    /// presence ONLY — it is never described as validation.
    /// </summary>
    public static (string Classification, string Evidence) Classify(
        string targetPath,
        IReadOnlyCollection<string> detectionPaths,
        Func<string, bool> fileExists,
        Func<string, bool?> signerPresent)
    {
        _ = fileExists;   // see doc comment: accepted by contract, not consulted
        string target = (targetPath ?? "").Trim();
        string classification;
        string evidence;

        if (target.Length == 0)
        {
            classification = "unattributed";
            evidence = "The entry has no target path, so it cannot be attributed to a detection or placed in a known location.";
        }
        else
        {
            string norm = Normalize(target);
            string? exact = null;
            string? filenameMatch = null;
            if (detectionPaths != null)
            {
                foreach (string detection in detectionPaths)
                {
                    if (string.IsNullOrWhiteSpace(detection)) continue;
                    string detNorm = Normalize(detection.Trim());
                    if (string.Equals(detNorm, norm, StringComparison.OrdinalIgnoreCase))
                    {
                        exact = detection.Trim();
                        break;
                    }
                    if (filenameMatch == null &&
                        string.Equals(FileNameOf(detNorm), FileNameOf(norm), StringComparison.OrdinalIgnoreCase) &&
                        IsUserWritableLocation(DirOf(detNorm)))
                    {
                        filenameMatch = detection.Trim();
                    }
                }
            }

            if (exact != null)
            {
                classification = "attributed-to-detection";
                evidence = $"The target path exactly matches a detection path ({exact}).";
            }
            else if (filenameMatch != null)
            {
                classification = "attributed-to-detection";
                evidence = $"The target file name matches a detection file name at the filename level only — the full paths differ (detection: {filenameMatch}).";
            }
            else if (IsUserWritableLocation(norm) && HasExtension(norm, SuspiciousExtensions))
            {
                classification = "suspicious-location";
                evidence = $"The target is an executable or script in a user-writable location ({target}).";
            }
            else if (IsSystemLocation(norm))
            {
                classification = "known-system-location";
                evidence = $"The target is located under a standard system directory ({target}).";
            }
            else
            {
                classification = "unattributed";
                evidence = $"The target does not match any detection path and is in neither a user-writable nor a standard system location ({target}).";
            }
        }

        bool? signed = null;
        if (signerPresent != null)
        {
            try { signed = signerPresent(target); }
            catch (Exception) { signed = null; /* a failing signer probe must not sink classification */ }
        }
        if (signed == true)
            evidence += " An Authenticode signature is present on the target (presence only — not validated).";
        else if (signed == false)
            evidence += " No Authenticode signature found on the target.";

        return (classification, evidence);
    }

    /// <summary>
    /// Extracts the executable path from a command string (a Run value, an
    /// ImagePath, a task action, …): a quoted first token is taken to its
    /// closing quote; otherwise the string is taken up to and including the
    /// first known executable extension when one is present (an unquoted
    /// path may itself contain spaces), else the first whitespace-delimited
    /// token. NOTHING is expanded — environment variables and relative
    /// names are returned exactly as written, because for offline entries
    /// the live system's environment is the wrong one to expand against.
    /// Mirrors PersistenceWatch.ExtractTargetPath's token rules, minus its
    /// live-system expansion/existence checks.
    /// </summary>
    public static string ExtractTargetPath(string target)
    {
        if (string.IsNullOrWhiteSpace(target)) return "";
        string cmd = target.Trim();

        if (cmd[0] == '"')
        {
            int close = cmd.IndexOf('"', 1);
            if (close > 1) return cmd.Substring(1, close - 1);
            if (close == 1) return "";
            cmd = cmd.Substring(1);   // unterminated quote: treat the rest as unquoted
        }

        // Earliest boundary-terminated occurrence of a known extension.
        int best = -1, bestLength = 0;
        foreach (string ext in ExecutableExtensions)
        {
            int from = 0;
            while (from < cmd.Length)
            {
                int idx = cmd.IndexOf(ext, from, StringComparison.OrdinalIgnoreCase);
                if (idx < 0) break;
                int after = idx + ext.Length;
                if (after >= cmd.Length || !char.IsLetterOrDigit(cmd[after]))
                {
                    if (best < 0 || idx < best) { best = idx; bestLength = ext.Length; }
                    break;
                }
                from = idx + 1;
            }
        }
        if (best >= 0) return cmd.Substring(0, best + bestLength);

        int space = cmd.IndexOfAny(new[] { ' ', '\t' });
        return space > 0 ? cmd.Substring(0, space) : cmd;
    }

    // ---- Location helpers -----------------------------------------------------

    private static string Normalize(string path) => path.Replace('/', '\\');

    private static string FileNameOf(string normalizedPath)
    {
        int slash = normalizedPath.LastIndexOf('\\');
        return slash >= 0 ? normalizedPath.Substring(slash + 1) : normalizedPath;
    }

    private static string DirOf(string normalizedPath)
    {
        int slash = normalizedPath.LastIndexOf('\\');
        return slash > 0 ? normalizedPath.Substring(0, slash) : "";
    }

    /// <summary>
    /// True when a (normalised, '\'-separated) path passes through a
    /// user-writable segment (Temp / AppData / Downloads), through the
    /// shared Public profile, or literally names %TEMP% / %APPDATA%.
    /// </summary>
    internal static bool IsUserWritableLocation(string normalizedPath)
    {
        if (normalizedPath.Contains("%TEMP%", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.Contains("%APPDATA%", StringComparison.OrdinalIgnoreCase))
            return true;
        if (normalizedPath.Contains(@"\Users\Public\", StringComparison.OrdinalIgnoreCase) ||
            normalizedPath.StartsWith(@"Users\Public\", StringComparison.OrdinalIgnoreCase))
            return true;
        foreach (string segment in normalizedPath.Split('\\'))
        {
            if (segment.Equals("Temp", StringComparison.OrdinalIgnoreCase) ||
                segment.Equals("AppData", StringComparison.OrdinalIgnoreCase) ||
                segment.Equals("Downloads", StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }

    private static bool IsSystemLocation(string normalizedPath) =>
        normalizedPath.Contains(@"\Windows\", StringComparison.OrdinalIgnoreCase) ||
        normalizedPath.Contains(@"\Program Files\", StringComparison.OrdinalIgnoreCase) ||
        normalizedPath.Contains(@"\Program Files (x86)\", StringComparison.OrdinalIgnoreCase);

    private static bool HasExtension(string normalizedPath, string[] extensions)
    {
        foreach (string ext in extensions)
        {
            if (normalizedPath.EndsWith(ext, StringComparison.OrdinalIgnoreCase))
                return true;
        }
        return false;
    }
}

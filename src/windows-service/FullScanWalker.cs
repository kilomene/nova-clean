namespace NovaClean.Service;

/// <summary>
/// Long-path helpers (Phase 3 §2). Legacy Win32 paths are limited to
/// MAX_PATH (260) characters; the verbatim <c>\\?\</c> prefix lifts that
/// limit for file APIs. .NET on Windows accepts the prefix everywhere the
/// service touches the filesystem, and the Rust engine's std::fs handles it
/// too — so paths at or beyond a safe threshold are passed to APIs in
/// verbatim form, while display/storage always uses the plain form.
/// </summary>
public static class LongPath
{
    /// <summary>Apply the verbatim prefix well before MAX_PATH so child paths still fit.</summary>
    public const int PrefixThreshold = 240;

    public static string ForApi(string path)
    {
        if (path.Length < PrefixThreshold) return path;
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal)) return path;
        if (path.StartsWith(@"\\", StringComparison.Ordinal))
            return @"\\?\UNC\" + path.Substring(2); // UNC: \\server\share -> \\?\UNC\server\share
        return @"\\?\" + path;
    }

    /// <summary>Strip the verbatim prefix for display/storage.</summary>
    public static string Display(string path)
    {
        if (path.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
            return @"\\" + path.Substring(8);
        if (path.StartsWith(@"\\?\", StringComparison.Ordinal))
            return path.Substring(4);
        return path;
    }
}

/// <summary>One traversal skip, recorded with its reason (Phase 3 §2: every skip is accounted).</summary>
public sealed class WalkSkip
{
    public string Path = "";
    /// <summary>reparse-directory | system-exclusion | access-denied | vanished | io-error | enumeration-truncated</summary>
    public string Reason = "";
    public string Detail = "";
}

/// <summary>Result of one safe traversal pass over a set of roots.</summary>
public sealed class WalkOutcome
{
    /// <summary>Files to scan, in deterministic (sorted) order — the stable order resume indexing relies on.</summary>
    public List<string> Files = new List<string>();
    public long DirsDiscovered;
    public long DirsScanned;
    public long DirsInaccessible;
    public long FilesDiscovered;
    /// <summary>Files dropped because the same physical file was already collected via another root.</summary>
    public long DuplicateFilesSkipped;
    public long SkippedReparseDirectories;
    public bool Truncated;
    /// <summary>Bounded list of recorded skips (first MaxRecordedSkips).</summary>
    public List<WalkSkip> Skips = new List<WalkSkip>();
}

/// <summary>
/// Safe filesystem enumeration for scans (Phase 3 §1/§2). Policy:
///  * Hidden and system entries are enumerated exactly like visible ones —
///    nothing is ever skipped for being hidden or system.
///  * Directory reparse points (junctions, symlinks) DISCOVERED during
///    traversal are never descended: following them can loop forever or
///    escape the scan roots into uncontrolled locations. Each is recorded.
///    A directory the caller named explicitly as a root IS scanned even if
///    it is itself a reparse point (the caller asked for that location;
///    its target is scanned once, under the root's own path).
///  * File reparse points are scanned as leaf files (a bounded single-file
///    read by the engine), never followed as directories.
///  * Directories and files are deduplicated by normalized full path, so
///    overlapping roots never scan the same location twice.
///  * Every directory that cannot be read is counted inaccessible with its
///    reason recorded — access denied, vanished mid-walk, or I/O error.
///  * Enumeration is bounded (MaxFiles); hitting the bound stops the walk
///    and flags truncation so coverage is reported as partial, never faked.
/// </summary>
/// <summary>Deduplication state shared across several Walk calls (one per
/// scan root), so per-root outcomes stay exact while the same physical
/// location reached through two roots is still walked only once.</summary>
public sealed class WalkState
{
    internal readonly HashSet<string> SeenDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    internal readonly HashSet<string> SeenFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
    internal long TotalFiles;
}

public static class FullScanWalker
{
    public const int MaxFiles = 2_000_000;
    public const int MaxRecordedSkips = 200;

    /// <param name="roots">Files or directories to start from.</param>
    /// <param name="excludedDirectory">Optional predicate: directories for
    /// which it returns true are not descended and are recorded as
    /// system-exclusions (used for the quarantine store, §8).</param>
    /// <param name="state">Optional shared dedupe state (see WalkState).</param>
    public static WalkOutcome Walk(IEnumerable<string> roots, CancellationToken ct,
        Func<string, bool>? excludedDirectory = null, Action<string, string>? log = null,
        WalkState? state = null)
    {
        var outcome = new WalkOutcome();
        state ??= new WalkState();
        var seenDirs = state.SeenDirs;
        var seenFiles = state.SeenFiles;
        var stack = new Stack<string>();

        void RecordSkip(string path, string reason, string detail)
        {
            if (outcome.Skips.Count < MaxRecordedSkips)
                outcome.Skips.Add(new WalkSkip { Path = path, Reason = reason, Detail = detail });
        }

        void NoteFile(string displayPath)
        {
            outcome.FilesDiscovered++;
            // Dedupe key: the path itself. Roots are normalized once (see
            // below), and enumeration builds child paths from the parent
            // path, so every path seen here is already in normalized form
            // by construction — no per-entry GetFullPath cost on huge trees.
            if (!seenFiles.Add(displayPath))
            {
                outcome.DuplicateFilesSkipped++;
                return;
            }
            if (state.TotalFiles >= MaxFiles)
            {
                outcome.Truncated = true;
                return;
            }
            state.TotalFiles++;
            outcome.Files.Add(displayPath);
        }

        foreach (string root in roots)
        {
            if (ct.IsCancellationRequested) break;
            string display = LongPath.Display(root);
            try
            {
                var rootInfo = new FileInfo(LongPath.ForApi(display));
                if (rootInfo.Exists) { NoteFile(display); continue; }
            }
            catch (Exception) { /* fall through to directory handling */ }
            // Normalize the root ONCE (collapses ".", "..", duplicate
            // separators, trailing slash); everything enumerated below it
            // inherits the normalized form.
            string normalized = NormalizeKey(display);
            if (seenDirs.Add(normalized)) stack.Push(normalized);
        }

        while (stack.Count > 0)
        {
            if (ct.IsCancellationRequested) break;
            if (outcome.Truncated) break;
            string dir = stack.Pop();
            outcome.DirsDiscovered++;

            if (excludedDirectory != null && excludedDirectory(dir))
            {
                RecordSkip(dir, "system-exclusion",
                    "Excluded from recursive scanning by policy (counted in the coverage report).");
                log?.Invoke(dir, "system-exclusion");
                continue;
            }

            IEnumerable<FileSystemInfo> entries;
            try
            {
                entries = new DirectoryInfo(LongPath.ForApi(dir)).EnumerateFileSystemInfos().ToList();
            }
            catch (UnauthorizedAccessException ex)
            {
                outcome.DirsInaccessible++;
                RecordSkip(dir, "access-denied", ex.Message);
                log?.Invoke(dir, "access-denied");
                continue;
            }
            catch (DirectoryNotFoundException ex)
            {
                outcome.DirsInaccessible++;
                RecordSkip(dir, "vanished", ex.Message);
                log?.Invoke(dir, "vanished");
                continue;
            }
            catch (Exception ex)
            {
                outcome.DirsInaccessible++;
                RecordSkip(dir, "io-error", ex.GetType().Name + ": " + ex.Message);
                log?.Invoke(dir, "io-error");
                continue;
            }
            outcome.DirsScanned++;

            foreach (FileSystemInfo entry in entries)
            {
                if (outcome.Truncated) break;
                string childDisplay = LongPath.Display(entry.FullName);
                bool isReparse = (entry.Attributes & FileAttributes.ReparsePoint) != 0;
                bool isDir = (entry.Attributes & FileAttributes.Directory) != 0;
                if (isDir)
                {
                    if (isReparse)
                    {
                        // Never descend a discovered reparse point (loop
                        // prevention + escape prevention). Recorded, and
                        // the target is still covered if it is reachable
                        // as a real directory under some root.
                        outcome.SkippedReparseDirectories++;
                        RecordSkip(childDisplay, "reparse-directory",
                            "Directory reparse point not descended (traversal policy).");
                        continue;
                    }
                    if (seenDirs.Add(childDisplay))
                        stack.Push(childDisplay);
                }
                else
                {
                    NoteFile(childDisplay);
                }
            }
        }

        if (outcome.Truncated)
            RecordSkip("", "enumeration-truncated",
                "Enumeration stopped at the per-scan bound of " + MaxFiles + " files; coverage is partial.");

        outcome.Files.Sort(StringComparer.OrdinalIgnoreCase);
        return outcome;
    }

    /// <summary>Normalized identity of a path for deduplication: full path,
    /// no trailing separator (except a volume root), case-insensitive on Windows.</summary>
    internal static string NormalizeKey(string path)
    {
        string full;
        try { full = Path.GetFullPath(LongPath.Display(path)); }
        catch (Exception) { full = path; }
        if (full.Length > 3) full = full.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar);
        return full;
    }

    /// <summary>True when <paramref name="path"/> equals or lives under <paramref name="directory"/>.</summary>
    internal static bool IsUnder(string path, string directory)
    {
        string p = NormalizeKey(path);
        string d = NormalizeKey(directory);
        return p.Equals(d, StringComparison.OrdinalIgnoreCase) ||
               p.StartsWith(d + Path.DirectorySeparatorChar, StringComparison.OrdinalIgnoreCase);
    }
}

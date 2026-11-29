using Microsoft.Win32;

namespace NovaClean.Service;

/// <summary>
/// One real user profile and the high-risk folders inside it that the
/// monitor watches and Quick Scan scans.
/// </summary>
public sealed class UserProfileFolders
{
    public string Sid { get; set; } = "";
    /// <summary>Profile root, e.g. C:\Users\Osh.</summary>
    public string ProfileRoot { get; set; } = "";
    /// <summary>Known folders under the profile that exist on disk.</summary>
    public string[] Folders { get; set; } = Array.Empty<string>();
}

/// <summary>
/// Enumerates REAL user profiles from the registry ProfileList
/// (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList).
///
/// This exists because the service runs as LocalSystem: resolving special
/// folders inside the service process yields the SYSTEM profile
/// (C:\Windows\System32\config\systemprofile\...), which is not where the
/// user keeps files (P1-003). The SYSTEM / LocalService / NetworkService
/// pseudo-profiles (S-1-5-18/19/20) and any profile rooted under the
/// Windows directory are skipped; every remaining profile contributes its
/// root plus the known folders that exist.
/// </summary>
public static class UserProfiles
{
    private const string ProfileListKey =
        @"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

    private static readonly HashSet<string> SkippedSids = new HashSet<string>(StringComparer.OrdinalIgnoreCase)
    {
        "S-1-5-18", // LocalSystem
        "S-1-5-19", // LocalService
        "S-1-5-20"  // NetworkService
    };

    /// <summary>Known high-risk folders, relative to a profile root.</summary>
    private static readonly string[] KnownFolderSuffixes =
    {
        "Desktop",
        "Documents",
        "Downloads",
        Path.Combine("AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup"),
        Path.Combine("AppData", "Local", "Temp")
    };

    public static UserProfileFolders[] Enumerate()
    {
        var profiles = new List<UserProfileFolders>();
        try
        {
            string windowsDir = Environment.GetFolderPath(Environment.SpecialFolder.Windows);
            using RegistryKey? listKey = Registry.LocalMachine.OpenSubKey(ProfileListKey);
            if (listKey == null) return Array.Empty<UserProfileFolders>();
            foreach (string sid in listKey.GetSubKeyNames())
            {
                if (SkippedSids.Contains(sid)) continue;
                // Short SIDs (S-1-5-xx service accounts and the like) are not
                // interactive user profiles; real user SIDs are longer.
                if (sid.Length < 10) continue;
                using RegistryKey? profileKey = listKey.OpenSubKey(sid);
                if (profileKey == null) continue;
                string? rawPath = profileKey.GetValue("ProfileImagePath") as string;
                if (string.IsNullOrWhiteSpace(rawPath)) continue;
                string root = Environment.ExpandEnvironmentVariables(rawPath).Trim();
                if (root.Length == 0) continue;
                // Never watch/scan the Windows directory's own profiles
                // (this is what filters out the systemprofile tree).
                if (!string.IsNullOrWhiteSpace(windowsDir) &&
                    root.StartsWith(windowsDir, StringComparison.OrdinalIgnoreCase))
                    continue;
                var folders = new List<string>();
                foreach (string suffix in KnownFolderSuffixes)
                {
                    string candidate = Path.Combine(root, suffix);
                    if (Directory.Exists(candidate)) folders.Add(candidate);
                }
                profiles.Add(new UserProfileFolders
                {
                    Sid = sid,
                    ProfileRoot = root,
                    Folders = folders.ToArray()
                });
            }
        }
        catch (Exception)
        {
            // Registry unavailable (non-Windows host, ACL) — return whatever
            // was gathered; callers treat an empty set as DEGRADED, never as
            // silently fine (P1-003).
        }
        return profiles.ToArray();
    }

    /// <summary>Every existing known folder across every real user profile.</summary>
    public static string[] AllKnownFolders()
    {
        return Enumerate()
            .SelectMany(p => p.Folders)
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    /// <summary>
    /// Quick-scan roots: every real profile's existing Desktop, Documents
    /// and Downloads (the high-risk subset of the known folders).
    /// </summary>
    public static string[] QuickScanRoots()
    {
        var roots = new List<string>();
        foreach (var profile in Enumerate())
        {
            foreach (string folder in profile.Folders)
            {
                string leaf = Path.GetFileName(folder.TrimEnd(Path.DirectorySeparatorChar, Path.AltDirectorySeparatorChar));
                if (leaf.Equals("Desktop", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Documents", StringComparison.OrdinalIgnoreCase) ||
                    leaf.Equals("Downloads", StringComparison.OrdinalIgnoreCase))
                    roots.Add(folder);
            }
        }
        return roots.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }
}

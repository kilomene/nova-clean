using System.Security.Cryptography;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 5 §1/§2: the OFFLINE remediation store that lives on the TARGET
/// volume (a non-running Windows installation) under
/// &lt;target&gt;\NovaCleanRecovery\. Shared by the Windows service (its
/// offline path) and the standalone recovery tool (NovaClean.Recovery),
/// which compile this same file — one implementation, two hosts.
///
/// Contents:
///   quarantine\            neutralised copies of removed files
///   quarantine-index.json  what was taken, from where, with hashes
///   recovery-journal.jsonl append-only record of every offline action
///   pending-boot-remediation.json
///                          registry persistence that CANNOT be edited in
///                          an offline hive by this product (the hive
///                          parser is read-only by design). The file is a
///                          PROPOSAL, not an authorization: the installed
///                          service on the booted system re-verifies every
///                          entry and requires FRESH owner consent in the
///                          local UI before acting on any of it.
///
/// Quarantine discipline mirrors the live store (P1-008): stream + hash,
/// copy, VERIFY the stored copy's hash, only then remove the original.
/// A file whose copy does not verify is never removed.
/// </summary>
public static class OfflineRemediation
{
    public const string StoreFolderName = "NovaCleanRecovery";

    public static string StoreDir(string targetRoot) => Path.Combine(targetRoot, StoreFolderName);
    public static string QuarantineDir(string targetRoot) => Path.Combine(StoreDir(targetRoot), "quarantine");
    public static string IndexPath(string targetRoot) => Path.Combine(StoreDir(targetRoot), "quarantine-index.json");
    public static string JournalPath(string targetRoot) => Path.Combine(StoreDir(targetRoot), "recovery-journal.jsonl");
    public static string PendingBootPath(string targetRoot) => Path.Combine(StoreDir(targetRoot), "pending-boot-remediation.json");

    // ---------------- path mapping ----------------

    /// <summary>The drive the offline installation lived on: taken from the
    /// target root when it is itself a drive root (D:\ → D:), else C:.</summary>
    public static string WindowsDriveOf(string targetRoot)
    {
        if (targetRoot.Length >= 2 && targetRoot[1] == ':' && char.IsLetter(targetRoot[0]))
            return char.ToUpperInvariant(targetRoot[0]) + ":";
        return "C:";
    }

    /// <summary>Maps an absolute Windows path recorded on the offline system
    /// (e.g. C:\Users\Victim\evil.exe) to the real path under the target
    /// root. Returns null when the path is not an absolute drive path.</summary>
    public static string? MapToTargetRoot(string targetRoot, string windowsPath)
    {
        if (windowsPath.Length < 3 || windowsPath[1] != ':' || (windowsPath[2] != '\\' && windowsPath[2] != '/'))
            return null;
        string relative = windowsPath.Substring(3).Replace('/', '\\');
        return Path.Combine(targetRoot, relative);
    }

    /// <summary>Inverse of MapToTargetRoot: a real path under the target
    /// root expressed as the Windows path it will have when that system boots.</summary>
    public static string MapToWindowsPath(string targetRoot, string targetRootedPath)
    {
        string root = Path.GetFullPath(targetRoot).TrimEnd('\\');
        string full = Path.GetFullPath(targetRootedPath);
        if (!full.StartsWith(root + "\\", StringComparison.OrdinalIgnoreCase)) return full;
        return WindowsDriveOf(targetRoot) + "\\" + full.Substring(root.Length + 1);
    }

    // ---------------- quarantine ----------------

    public sealed class OfflineQuarantineItem
    {
        public string Id { get; set; } = "";
        /// <summary>Path as recorded on the offline system (C:\...).</summary>
        public string OriginalWindowsPath { get; set; } = "";
        /// <summary>Real path the file occupied under the target root.</summary>
        public string TargetRootedPath { get; set; } = "";
        public string StoredName { get; set; } = "";
        public string Sha256 { get; set; } = "";
        public long SizeBytes { get; set; }
        public string Reason { get; set; } = "";
        public DateTimeOffset QuarantinedAtUtc { get; set; }
    }

    public static List<OfflineQuarantineItem> ReadIndex(string targetRoot)
    {
        try
        {
            string path = IndexPath(targetRoot);
            if (!File.Exists(path)) return new List<OfflineQuarantineItem>();
            var items = JsonSerializer.Deserialize<List<OfflineQuarantineItem>>(File.ReadAllText(path), JsonOptions.Default);
            return items ?? new List<OfflineQuarantineItem>();
        }
        catch (Exception) { return new List<OfflineQuarantineItem>(); }
    }

    private static void WriteIndex(string targetRoot, List<OfflineQuarantineItem> items)
    {
        Directory.CreateDirectory(StoreDir(targetRoot));
        string tmp = IndexPath(targetRoot) + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(items, JsonOptions.Default));
        File.Move(tmp, IndexPath(targetRoot), overwrite: true);
    }

    /// <summary>Streams a file through SHA-256. False when unreadable.</summary>
    public static bool TryHashFile(string path, out string sha256Hex, out long sizeBytes)
    {
        sha256Hex = "";
        sizeBytes = 0;
        try
        {
            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.Read);
            using var sha = SHA256.Create();
            sha256Hex = Convert.ToHexString(sha.ComputeHash(stream)).ToLowerInvariant();
            sizeBytes = stream.Length;
            return true;
        }
        catch (Exception) { return false; }
    }

    /// <summary>
    /// Moves a file from the offline target into the target-local
    /// quarantine: hash → copy → verify stored copy → delete original.
    /// The stored copy is byte-identical (this store exists so the file
    /// can be restored byte-for-byte or examined forensically); it is kept
    /// under a GUID name with no extension, so nothing on any system will
    /// execute it by association. Throws with an honest message on failure;
    /// on a verify failure the original is left untouched.
    /// </summary>
    public static OfflineQuarantineItem QuarantineFile(string targetRoot, string targetRootedPath, string reason)
    {
        if (!TryHashFile(targetRootedPath, out string hash, out long size))
            throw new IOException("Could not read/hash the file to quarantine: " + targetRootedPath);
        string id = Guid.NewGuid().ToString("N");
        string storedName = id + ".bin";
        Directory.CreateDirectory(QuarantineDir(targetRoot));
        string storedPath = Path.Combine(QuarantineDir(targetRoot), storedName);
        using (var src = new FileStream(targetRootedPath, FileMode.Open, FileAccess.Read, FileShare.Read))
        using (var dst = new FileStream(storedPath, FileMode.CreateNew, FileAccess.Write, FileShare.None))
        {
            src.CopyTo(dst, 81920);
            dst.Flush(flushToDisk: true);
        }
        if (!TryHashFile(storedPath, out string storedHash, out _) ||
            !string.Equals(storedHash, hash, StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(storedPath); } catch (Exception) { }
            throw new IOException("Stored copy failed hash verification; the original was left in place: " + targetRootedPath);
        }
        var item = new OfflineQuarantineItem
        {
            Id = id,
            OriginalWindowsPath = MapToWindowsPath(targetRoot, targetRootedPath),
            TargetRootedPath = targetRootedPath,
            StoredName = storedName,
            Sha256 = hash,
            SizeBytes = size,
            Reason = reason,
            QuarantinedAtUtc = DateTimeOffset.UtcNow
        };
        var items = ReadIndex(targetRoot);
        items.Add(item);
        WriteIndex(targetRoot, items);
        File.Delete(targetRootedPath);
        Journal(targetRoot, "quarantine", targetRootedPath + " -> quarantine/" + storedName + " sha256=" + hash + " (" + reason + ")");
        return item;
    }

    /// <summary>Restores one quarantined file to its original location.
    /// Refuses when the stored bytes no longer match the recorded hash, or
    /// when a file already occupies the destination (never overwrites).</summary>
    public static bool RestoreFile(string targetRoot, string id, out string error)
    {
        error = "";
        var items = ReadIndex(targetRoot);
        var item = items.FirstOrDefault(i => i.Id == id);
        if (item == null) { error = "No offline quarantine item with id " + id + "."; return false; }
        string storedPath = Path.Combine(QuarantineDir(targetRoot), item.StoredName);
        if (!File.Exists(storedPath)) { error = "Stored object is missing: " + storedPath; return false; }
        if (!TryHashFile(storedPath, out string hash, out _) ||
            !string.Equals(hash, item.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            error = "Stored object hash does not match the recorded hash; restore refused (the stored copy may be corrupted or tampered with).";
            return false;
        }
        if (File.Exists(item.TargetRootedPath)) { error = "A file already exists at the destination; restore refused (never overwrites): " + item.TargetRootedPath; return false; }
        string? dir = Path.GetDirectoryName(item.TargetRootedPath);
        if (dir != null) Directory.CreateDirectory(dir);
        File.Copy(storedPath, item.TargetRootedPath);
        if (!TryHashFile(item.TargetRootedPath, out string restoredHash, out _) ||
            !string.Equals(restoredHash, item.Sha256, StringComparison.OrdinalIgnoreCase))
        {
            try { File.Delete(item.TargetRootedPath); } catch (Exception) { }
            error = "Restored copy failed hash verification and was removed again.";
            return false;
        }
        File.Delete(storedPath);
        items.Remove(item);
        WriteIndex(targetRoot, items);
        Journal(targetRoot, "restore", item.TargetRootedPath + " restored from quarantine/" + item.StoredName);
        return true;
    }

    /// <summary>Re-hashes every stored object. Returns (checked, failed).</summary>
    public static (int Checked, int Failed) VerifyQuarantineIntegrity(string targetRoot)
    {
        int failed = 0;
        var items = ReadIndex(targetRoot);
        foreach (var item in items)
        {
            string storedPath = Path.Combine(QuarantineDir(targetRoot), item.StoredName);
            if (!TryHashFile(storedPath, out string hash, out _) ||
                !string.Equals(hash, item.Sha256, StringComparison.OrdinalIgnoreCase))
                failed++;
        }
        return (items.Count, failed);
    }

    // ---------------- journal ----------------

    /// <summary>Appends one line to the target's recovery journal. Never throws.</summary>
    public static void Journal(string targetRoot, string action, string detail)
    {
        try
        {
            Directory.CreateDirectory(StoreDir(targetRoot));
            var entry = new Dictionary<string, object>
            {
                { "atUtc", DateTimeOffset.UtcNow.ToString("o") },
                { "action", action },
                { "detail", detail }
            };
            File.AppendAllText(JournalPath(targetRoot),
                JsonSerializer.Serialize(entry, JsonOptions.Default) + "\n");
        }
        catch (Exception) { /* the journal must never take remediation down with it */ }
    }

    // ---------------- pending-boot proposals ----------------

    public sealed class PendingBootFile
    {
        public int Version { get; set; } = 1;
        public DateTimeOffset CreatedAtUtc { get; set; }
        public string ThreatName { get; set; } = "";
        public string Note { get; set; } =
            "PROPOSAL ONLY — written by the offline recovery environment. Registry persistence cannot be edited in an offline hive by NOVA Clean (the hive parser is read-only by design). " +
            "The installed NOVA Clean service must re-verify every entry against the live system and obtain FRESH owner consent in the local UI before acting. This file authorizes nothing by itself.";
        public List<PendingBootEntry> Entries { get; set; } = new List<PendingBootEntry>();
    }

    public sealed class PendingBootEntry
    {
        public string Id { get; set; } = "";
        public string Kind { get; set; } = "";
        public string Name { get; set; } = "";
        public string Target { get; set; } = "";
        public string Location { get; set; } = "";
        /// <summary>SHA-256 binding id+target+location at proposal time (same scheme as live plans).</summary>
        public string TargetHash { get; set; } = "";
    }

    public static PendingBootFile? ReadPendingBoot(string targetRoot)
    {
        try
        {
            string path = PendingBootPath(targetRoot);
            if (!File.Exists(path)) return null;
            return JsonSerializer.Deserialize<PendingBootFile>(File.ReadAllText(path), JsonOptions.Default);
        }
        catch (Exception) { return null; }
    }

    /// <summary>Merges entries into the target's pending-boot proposal file
    /// (deduplicated by entry id) and journals the fact.</summary>
    public static void AddPendingBootEntries(string targetRoot, string threatName, IEnumerable<PendingBootEntry> entries)
    {
        var file = ReadPendingBoot(targetRoot) ?? new PendingBootFile { CreatedAtUtc = DateTimeOffset.UtcNow, ThreatName = threatName };
        var known = new HashSet<string>(file.Entries.Select(e => e.Id), StringComparer.OrdinalIgnoreCase);
        int added = 0;
        foreach (var e in entries)
        {
            if (known.Add(e.Id)) { file.Entries.Add(e); added++; }
        }
        Directory.CreateDirectory(StoreDir(targetRoot));
        string tmp = PendingBootPath(targetRoot) + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(file, JsonOptions.Default));
        File.Move(tmp, PendingBootPath(targetRoot), overwrite: true);
        Journal(targetRoot, "pending-boot", added + " registry persistence entr(ies) recorded as pending-boot proposals for threat '" + threatName + "'.");
    }

    /// <summary>Removes entries from the pending-boot proposal file (the
    /// rollback path). Deletes the file when no entries remain. Returns how
    /// many entries were removed.</summary>
    public static int RemovePendingBootEntries(string targetRoot, IEnumerable<string> entryIds)
    {
        var file = ReadPendingBoot(targetRoot);
        if (file == null) return 0;
        var ids = new HashSet<string>(entryIds, StringComparer.OrdinalIgnoreCase);
        int removed = file.Entries.RemoveAll(e => ids.Contains(e.Id));
        if (removed == 0) return 0;
        if (file.Entries.Count == 0)
        {
            try { File.Delete(PendingBootPath(targetRoot)); } catch (Exception) { }
        }
        else
        {
            string tmp = PendingBootPath(targetRoot) + ".tmp";
            File.WriteAllText(tmp, JsonSerializer.Serialize(file, JsonOptions.Default));
            File.Move(tmp, PendingBootPath(targetRoot), overwrite: true);
        }
        Journal(targetRoot, "pending-boot-rollback", removed + " pending-boot proposal entr(ies) withdrawn.");
        return removed;
    }
}

using System.Security.Cryptography;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Quarantine store. Items live as files inside &lt;dataDir&gt;\quarantine, named
/// ONLY by their opaque id — never by a caller-supplied path. The index
/// (quarantine-index.json) maps id -> original path/metadata.
/// IPC restore/delete take an id and resolve it here, inside this store only;
/// there is no code path that lets a caller name an arbitrary file.
/// </summary>
public sealed class QuarantineStore
{
    private readonly string _dir;
    private readonly string _indexPath;
    private readonly object _lock = new object();
    private List<QuarantineItemDto> _items = new List<QuarantineItemDto>();

    public QuarantineStore(string dataDir)
    {
        _dir = Path.Combine(dataDir, "quarantine");
        Directory.CreateDirectory(_dir);
        _indexPath = Path.Combine(dataDir, "quarantine-index.json");
        Load();
    }

    private void Load()
    {
        try
        {
            if (File.Exists(_indexPath))
            {
                var loaded = JsonSerializer.Deserialize<List<QuarantineItemDto>>(File.ReadAllText(_indexPath), JsonOptions.Default);
                if (loaded != null) _items = loaded;
            }
        }
        catch (Exception) { _items = new List<QuarantineItemDto>(); }
    }

    private void SaveLocked()
    {
        string tmp = _indexPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_items, JsonOptions.Default));
        File.Move(tmp, _indexPath, true);
    }

    public int Count { get { lock (_lock) { return _items.Count; } } }

    public QuarantineItemDto[] List()
    {
        lock (_lock) { return _items.ToArray(); }
    }

    /// <summary>Moves a file into quarantine. Called by service-internal code only (never directly by IPC path input).</summary>
    public QuarantineItemDto Add(string sourcePath, string reason)
    {
        string id = Guid.NewGuid().ToString("N");
        string stored = Path.Combine(_dir, id + ".quarantined");
        byte[] bytes = ReadWithRetry(sourcePath);
        string sha = Convert.ToHexString(SHA256.HashData(bytes)).ToLowerInvariant();
        File.WriteAllBytes(stored, bytes);
        File.Delete(sourcePath);
        var item = new QuarantineItemDto
        {
            Id = id,
            OriginalPath = sourcePath,
            DisplayName = Path.GetFileName(sourcePath),
            SizeBytes = bytes.LongLength,
            Sha256 = sha,
            Reason = reason,
            QuarantinedAtUtc = DateTimeOffset.UtcNow
        };
        lock (_lock) { _items.Add(item); SaveLocked(); }
        return item;
    }

    /// <summary>Restores the item to its recorded original path. Returns false when the id is unknown.</summary>
    public bool Restore(string id, out string error)
    {
        error = "";
        QuarantineItemDto? item;
        lock (_lock) { item = _items.Find(i => i.Id == id); }
        if (item == null) { error = "No quarantine item with that id."; return false; }
        string stored = StoredPath(item.Id);
        if (!File.Exists(stored)) { error = "The quarantined file is missing from the store."; return false; }
        if (File.Exists(item.OriginalPath)) { error = "A file already exists at the original path; restore refused to avoid overwriting it."; return false; }
        string? parent = Path.GetDirectoryName(item.OriginalPath);
        if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
        File.Move(stored, item.OriginalPath);
        lock (_lock) { _items.Remove(item); SaveLocked(); }
        return true;
    }

    /// <summary>Permanently deletes the stored file for the id. Returns false when the id is unknown.</summary>
    public bool Delete(string id, out string error)
    {
        error = "";
        QuarantineItemDto? item;
        lock (_lock) { item = _items.Find(i => i.Id == id); }
        if (item == null) { error = "No quarantine item with that id."; return false; }
        string stored = StoredPath(item.Id);
        if (File.Exists(stored)) File.Delete(stored);
        lock (_lock) { _items.Remove(item); SaveLocked(); }
        return true;
    }

    private string StoredPath(string id)
    {
        // The id is validated as a bare GUID-shaped token before it ever reaches
        // a path join, so a hostile id cannot escape the quarantine directory.
        foreach (char c in id)
            if (!char.IsLetterOrDigit(c) && c != '-')
                throw new InvalidOperationException("Invalid quarantine id.");
        return Path.Combine(_dir, id + ".quarantined");
    }

    internal static byte[] ReadWithRetry(string path)
    {
        // Files reported by the watcher may still be locked by their writer:
        // retry briefly instead of failing the read.
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try { return File.ReadAllBytes(path); }
            catch (IOException) { Thread.Sleep(200); }
        }
        return File.ReadAllBytes(path);
    }
}

using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Quarantine store. Items live as files inside &lt;dataDir&gt;\quarantine, named
/// ONLY by their opaque id — never by a caller-supplied path. The index
/// (quarantine-index.json) maps id -> original path/metadata.
/// IPC restore/delete take an id and resolve it here, inside this store only;
/// there is no code path that lets a caller name an arbitrary file.
///
/// Crash-safety and integrity discipline (P1-008), ported from the Rust
/// reference store (src/engine/src/quarantine.rs):
///  * Add STREAMS the file (never a whole-file read into memory), computing
///    SHA-256 during the copy, into a temp stored object; the stored object
///    is fsynced and its hash re-verified before anything else happens.
///  * A journal record (quarantine-journal.jsonl: BEGIN, fsynced) is written
///    BEFORE the original is deleted; the index is saved; the original is
///    deleted; COMMIT is appended. Any failure before the delete removes the
///    temp/stored object and leaves the original untouched.
///  * Stored content is NEUTRALISED: the stored bytes are the original bytes
///    XORed with a repeating 32-byte key derived from SHA-256 of the item
///    id. This is reversible obfuscation — NOT encryption — whose purpose is
///    only that a stored file is not a live, directly usable copy of the
///    malware. The hash recorded in the index is of the ORIGINAL content.
///  * Restore de-transforms to a temp file, hashes it, and compares against
///    the recorded hash: a mismatch deletes the temp, refuses with an
///    integrity error, and keeps the item. A match is moved into place
///    (no-overwrite and id-traversal validation unchanged).
///  * Load reconciles: a journal BEGIN without COMMIT whose original is
///    still present is rolled back (stored object discarded); a BEGIN
///    without COMMIT whose original is gone but whose stored object
///    verifies is completed into the index (adopted); stored objects with
///    no index entry are adopted as Detection="recovered-orphan" entries.
/// </summary>
public sealed class QuarantineStore
{
    private const int CopyBufferSize = 81920;

    private readonly string _dir;
    private readonly string _dataDir;
    private readonly string _indexPath;
    private readonly string _journalPath;
    private readonly object _lock = new object();
    private List<QuarantineItemDto> _items = new List<QuarantineItemDto>();

    /// <summary>Optional event sink (wired to the service event log by ServiceCore-free
    /// internal wiring: the store logs reconciliation events here when set).</summary>
    public Action<string>? EventSink { get; set; }

    public QuarantineStore(string dataDir)
    {
        _dataDir = dataDir;
        _dir = Path.Combine(dataDir, "quarantine");
        Directory.CreateDirectory(_dir);
        _indexPath = Path.Combine(dataDir, "quarantine-index.json");
        _journalPath = Path.Combine(dataDir, "quarantine-journal.jsonl");
        Load();
    }

    /// <summary>The service data directory this store lives under.</summary>
    internal string DataDir => _dataDir;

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
        Reconcile();
    }

    // ---- Journal -----------------------------------------------------------

    private sealed class JournalEntry
    {
        public string Op = "";      // BEGIN | COMMIT
        public string Id = "";
        public string Sha256 = "";
        public string OriginalPath = "";
    }

    private void JournalAppend(string op, string id, string sha256, string originalPath)
    {
        var record = new Dictionary<string, string>
        {
            ["op"] = op,
            ["id"] = id,
            ["sha256"] = sha256,
            ["originalPath"] = originalPath,
            ["atUtc"] = DateTimeOffset.UtcNow.ToString("o")
        };
        byte[] line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(record, JsonOptions.Default) + "\n");
        using var fs = new FileStream(_journalPath, FileMode.Append, FileAccess.Write, FileShare.Read);
        fs.Write(line, 0, line.Length);
        fs.Flush(true); // fsync: the journal must be durable before the delete it authorises
    }

    private List<JournalEntry> ReadJournal()
    {
        var entries = new List<JournalEntry>();
        try
        {
            if (!File.Exists(_journalPath)) return entries;
            foreach (string line in File.ReadLines(_journalPath))
            {
                if (string.IsNullOrWhiteSpace(line)) continue;
                try
                {
                    using var doc = JsonDocument.Parse(line);
                    var r = doc.RootElement;
                    entries.Add(new JournalEntry
                    {
                        Op = r.TryGetProperty("op", out var op) ? op.GetString() ?? "" : "",
                        Id = r.TryGetProperty("id", out var id) ? id.GetString() ?? "" : "",
                        Sha256 = r.TryGetProperty("sha256", out var sha) ? sha.GetString() ?? "" : "",
                        OriginalPath = r.TryGetProperty("originalPath", out var p) ? p.GetString() ?? "" : ""
                    });
                }
                catch (Exception) { /* a torn final line is ignored; earlier complete lines stand */ }
            }
        }
        catch (Exception) { }
        return entries;
    }

    // ---- Reconciliation (P1-008c) ------------------------------------------

    private void Reconcile()
    {
        bool indexChanged = false;
        try
        {
            // (1) Journal BEGINs without a matching COMMIT.
            var open = new Dictionary<string, JournalEntry>(StringComparer.Ordinal);
            foreach (var e in ReadJournal())
            {
                if (e.Op == "BEGIN") open[e.Id] = e;
                else if (e.Op == "COMMIT") open.Remove(e.Id);
            }
            foreach (var (id, begin) in open)
            {
                if (!IsValidId(id)) continue;
                string stored = StoredPath(id);
                bool inIndex = _items.Exists(i => i.Id == id);
                if (inIndex) continue; // the index save landed; only the COMMIT line was lost — nothing to repair
                if (File.Exists(begin.OriginalPath))
                {
                    // Original still present → the delete never happened:
                    // roll back by discarding the stored object.
                    TryDelete(stored);
                    TryDelete(stored + ".tmp");
                    LogEvent("Quarantine reconciliation: rolled back incomplete quarantine of '" +
                        begin.OriginalPath + "' (original still present; stored object discarded).");
                }
                else if (File.Exists(stored) && VerifyStoredObject(id, stored, begin.Sha256))
                {
                    // Original gone and the stored object verifies → the
                    // quarantine effectively completed; adopt it into the
                    // index and close the journal entry.
                    var item = new QuarantineItemDto
                    {
                        Id = id,
                        OriginalPath = begin.OriginalPath,
                        DisplayName = Path.GetFileName(begin.OriginalPath),
                        SizeBytes = OriginalSizeFromStored(stored),
                        Sha256 = begin.Sha256,
                        Reason = "recovered-interrupted-quarantine",
                        QuarantinedAtUtc = DateTimeOffset.UtcNow
                    };
                    _items.Add(item);
                    indexChanged = true;
                    JournalAppend("COMMIT", id, begin.Sha256, begin.OriginalPath);
                    LogEvent("Quarantine reconciliation: completed interrupted quarantine of '" +
                        begin.OriginalPath + "' (stored object verified; adopted into the index).");
                }
                else
                {
                    // Original gone and the stored object does not verify:
                    // nothing trustworthy remains to adopt; discard it.
                    TryDelete(stored);
                    TryDelete(stored + ".tmp");
                    LogEvent("Quarantine reconciliation: discarded unverifiable stored object for '" +
                        begin.OriginalPath + "' (original missing, stored object failed verification).");
                }
            }

            // (2) Stored objects with no index entry → adopt as recovered orphans.
            foreach (string file in Directory.EnumerateFiles(_dir, "*.quarantined"))
            {
                string id = Path.GetFileNameWithoutExtension(file);
                if (!IsValidId(id)) continue;
                if (_items.Exists(i => i.Id == id)) continue;
                // De-transform + hash: the orphan's original hash is computed
                // from its own content (the transform is its own inverse).
                string? sha = TryHashDeTransformed(id, file, out long size);
                if (sha == null) continue; // unreadable orphan: leave it on disk, do not invent an entry
                _items.Add(new QuarantineItemDto
                {
                    Id = id,
                    OriginalPath = "",
                    DisplayName = id,
                    SizeBytes = size,
                    Sha256 = sha,
                    Reason = "recovered-orphan",
                    QuarantinedAtUtc = DateTimeOffset.UtcNow
                });
                indexChanged = true;
                LogEvent("Quarantine reconciliation: adopted orphaned stored object " + id +
                    " as a recovered-orphan entry (Detection=recovered-orphan).");
            }

            // Temp objects are never valid state: a leftover .tmp means its
            // Add failed before the journal BEGIN (or during rollback).
            foreach (string file in Directory.EnumerateFiles(_dir, "*.tmp"))
                TryDelete(file);
        }
        catch (Exception ex)
        {
            LogEvent("Quarantine reconciliation failed: " + ex.Message);
        }
        if (indexChanged)
        {
            lock (_lock) { SaveLocked(); }
        }
    }

    private void LogEvent(string message)
    {
        // Durable record: a RECONCILE line in the journal file itself, plus
        // the optional in-process event sink (ServiceCore may wire it to the
        // service event log — see integration notes).
        try
        {
            var record = new Dictionary<string, string>
            {
                ["op"] = "RECONCILE",
                ["message"] = message,
                ["atUtc"] = DateTimeOffset.UtcNow.ToString("o")
            };
            byte[] line = Encoding.UTF8.GetBytes(JsonSerializer.Serialize(record, JsonOptions.Default) + "\n");
            using var fs = new FileStream(_journalPath, FileMode.Append, FileAccess.Write, FileShare.Read);
            fs.Write(line, 0, line.Length);
            fs.Flush(true);
        }
        catch (Exception) { }
        try { EventSink?.Invoke(message); } catch (Exception) { }
    }

    // ---- Transform (P1-008b) -----------------------------------------------

    /// <summary>
    /// The neutralisation key: 32 bytes derived from SHA-256 of the item id.
    /// XOR with this repeating key is its own inverse, so the same routine
    /// transforms on store and de-transforms on restore/verify.
    /// </summary>
    private static byte[] TransformKey(string id)
    {
        return SHA256.HashData(Encoding.UTF8.GetBytes("nova-clean-quarantine:" + id));
    }

    private static void XorInPlace(Span<byte> buffer, byte[] key, long streamOffset)
    {
        for (int i = 0; i < buffer.Length; i++)
            buffer[i] = (byte)(buffer[i] ^ key[(int)((streamOffset + i) % key.Length)]);
    }

    // ---- Streaming helpers (no whole-file reads anywhere) -------------------

    /// <summary>
    /// Streams <paramref name="sourcePath"/> into a NEW stored object at
    /// <paramref name="tempStoredPath"/>, XOR-transforming and computing the
    /// SHA-256 of the ORIGINAL content during the copy. Retries briefly on
    /// lock (a watcher-reported file may still be held by its writer).
    /// Returns (sha256-of-original, size).
    /// </summary>
    private static (string Sha256, long Size) StreamTransformCopy(string sourcePath, string tempStoredPath, byte[] key)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using var input = new FileStream(sourcePath, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var output = new FileStream(tempStoredPath, FileMode.Create, FileAccess.Write, FileShare.None);
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[CopyBufferSize];
                long offset = 0;
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    hasher.AppendData(buffer, 0, read);
                    XorInPlace(buffer.AsSpan(0, read), key, offset);
                    output.Write(buffer, 0, read);
                    offset += read;
                }
                output.Flush(true); // fsync the stored object before it is trusted
                string sha = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
                return (sha, offset);
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(200);
            }
        }
    }

    /// <summary>Streams a stored object, de-transforms it, and returns the SHA-256 of the restored content.</summary>
    private static string HashDeTransformed(string storedPath, byte[] key, out long size)
    {
        using var input = new FileStream(storedPath, FileMode.Open, FileAccess.Read, FileShare.Read);
        using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
        byte[] buffer = new byte[CopyBufferSize];
        long offset = 0;
        int read;
        while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
        {
            XorInPlace(buffer.AsSpan(0, read), key, offset);
            hasher.AppendData(buffer, 0, read);
            offset += read;
        }
        size = offset;
        return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
    }

    private static string? TryHashDeTransformed(string id, string storedPath, out long size)
    {
        size = 0;
        try { return HashDeTransformed(storedPath, TransformKey(id), out size); }
        catch (Exception) { return null; }
    }

    /// <summary>Verifies a stored object: de-transformed content hashes to the recorded original hash.</summary>
    private bool VerifyStoredObject(string id, string storedPath, string expectedSha256)
    {
        if (string.IsNullOrEmpty(expectedSha256)) return false;
        string? actual = TryHashDeTransformed(id, storedPath, out _);
        return actual != null && string.Equals(actual, expectedSha256, StringComparison.OrdinalIgnoreCase);
    }

    private static long OriginalSizeFromStored(string storedPath)
    {
        // The transform is length-preserving, so the stored size IS the original size.
        try { return new FileInfo(storedPath).Length; } catch (Exception) { return 0; }
    }

    private static void TryDelete(string path)
    {
        try { if (File.Exists(path)) File.Delete(path); } catch (Exception) { }
    }

    // ---- Index ---------------------------------------------------------------

    private void SaveLocked()
    {
        string tmp = _indexPath + ".tmp";
        File.WriteAllText(tmp, JsonSerializer.Serialize(_items, JsonOptions.Default));
        File.Move(tmp, _indexPath, true);
    }

    public int Count { get { lock (_lock) { return _items.Count; } } }

    /// <summary>The directory holding the neutralised stored objects
    /// (&lt;dataDir&gt;\quarantine). Phase 3: scans exclude this directory
    /// from recursive scanning and verify it independently instead (§8).</summary>
    public string StoreDirectory => _dir;

    /// <summary>
    /// Phase 3 §8 independent integrity check: re-hash every stored object
    /// (de-transformed) against the hash recorded at quarantine time.
    /// Returns (checked, failed) — an object whose stored file is missing
    /// or whose content no longer hashes to the recorded value counts as
    /// failed. Read-only: nothing is restored, moved or deleted here.
    /// </summary>
    public (int Checked, int Failed) VerifyAllIntegrity()
    {
        QuarantineItemDto[] snapshot;
        lock (_lock) { snapshot = _items.ToArray(); }
        int failed = 0;
        foreach (QuarantineItemDto item in snapshot)
        {
            string stored = StoredPath(item.Id);
            bool ok;
            try { ok = File.Exists(stored) && VerifyStoredObject(item.Id, stored, item.Sha256); }
            catch (Exception) { ok = false; }
            if (!ok) failed++;
        }
        return (snapshot.Length, failed);
    }

    public QuarantineItemDto[] List()
    {
        lock (_lock) { return _items.ToArray(); }
    }

    // ---- Add (P1-008a) -------------------------------------------------------

    /// <summary>Moves a file into quarantine. Called by service-internal code only (never directly by IPC path input).</summary>
    public QuarantineItemDto Add(string sourcePath, string reason)
    {
        string id = Guid.NewGuid().ToString("N");
        string stored = StoredPath(id);
        string tempStored = stored + ".tmp";
        byte[] key = TransformKey(id);
        string sha;
        long size;
        try
        {
            // 1. Stream-copy (transform + hash of the original) to a temp object.
            (sha, size) = StreamTransformCopy(sourcePath, tempStored, key);
            // 2. Publish the stored object and fsync-verified: re-read it and
            //    verify the de-transformed hash matches the recorded hash
            //    BEFORE the original is touched.
            File.Move(tempStored, stored, true);
            if (!VerifyStoredObject(id, stored, sha))
                throw new InvalidOperationException("Stored quarantine object failed hash verification; original left untouched.");
            // 3. Journal BEGIN (fsynced) BEFORE deleting the original.
            JournalAppend("BEGIN", id, sha, sourcePath);
            // 4. Save the index.
            var item = new QuarantineItemDto
            {
                Id = id,
                OriginalPath = sourcePath,
                DisplayName = Path.GetFileName(sourcePath),
                SizeBytes = size,
                Sha256 = sha,
                Reason = reason,
                QuarantinedAtUtc = DateTimeOffset.UtcNow
            };
            lock (_lock) { _items.Add(item); SaveLocked(); }
            // 5. Delete the original, then journal COMMIT.
            File.Delete(sourcePath);
            JournalAppend("COMMIT", id, sha, sourcePath);
            return item;
        }
        catch (Exception)
        {
            // Any failure before/around the delete: remove the stored objects
            // and leave the original untouched (if the delete itself already
            // happened, reconciliation on next load completes the commit from
            // the journal + verified stored object).
            TryDelete(tempStored);
            if (!File.Exists(sourcePath)) throw; // delete already landed — do not discard the only copy
            TryDelete(stored);
            lock (_lock)
            {
                var existing = _items.Find(i => i.Id == id);
                if (existing != null) { _items.Remove(existing); SaveLocked(); }
            }
            throw;
        }
    }

    // ---- Restore (P1-008b) ---------------------------------------------------

    /// <summary>Restores the item to its recorded original path. Returns false when the id is unknown.</summary>
    public bool Restore(string id, out string error)
    {
        error = "";
        QuarantineItemDto? item;
        lock (_lock) { item = _items.Find(i => i.Id == id); }
        if (item == null) { error = "No quarantine item with that id."; return false; }
        string stored = StoredPath(item.Id);
        if (!File.Exists(stored)) { error = "The quarantined file is missing from the store."; return false; }
        if (string.IsNullOrEmpty(item.OriginalPath)) { error = "This recovered item has no recorded original path; restore is not possible."; return false; }
        if (File.Exists(item.OriginalPath)) { error = "A file already exists at the original path; restore refused to avoid overwriting it."; return false; }

        // De-transform to a temp file in the quarantine dir, hash it, and
        // compare against the recorded hash BEFORE anything is moved into
        // place. Mismatch → delete the temp, refuse with an integrity error,
        // and KEEP the item (P1-008).
        string tempRestore = stored + ".restoring";
        try
        {
            byte[] key = TransformKey(item.Id);
            string actualSha;
            using (var input = new FileStream(stored, FileMode.Open, FileAccess.Read, FileShare.Read))
            using (var output = new FileStream(tempRestore, FileMode.Create, FileAccess.Write, FileShare.None))
            using (var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256))
            {
                byte[] buffer = new byte[CopyBufferSize];
                long offset = 0;
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                {
                    XorInPlace(buffer.AsSpan(0, read), key, offset);
                    hasher.AppendData(buffer, 0, read);
                    output.Write(buffer, 0, read);
                    offset += read;
                }
                output.Flush(true);
                actualSha = Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            }
            if (!string.Equals(actualSha, item.Sha256, StringComparison.OrdinalIgnoreCase))
            {
                TryDelete(tempRestore);
                error = "Integrity check failed: the stored file's hash does not match the recorded hash; restore refused and the item was kept in quarantine.";
                return false;
            }
            string? parent = Path.GetDirectoryName(item.OriginalPath);
            if (!string.IsNullOrEmpty(parent)) Directory.CreateDirectory(parent);
            File.Move(tempRestore, item.OriginalPath);
        }
        catch (Exception ex)
        {
            TryDelete(tempRestore);
            error = "Restore failed: " + ex.Message;
            return false;
        }
        TryDelete(stored);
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

    private static bool IsValidId(string id)
    {
        if (string.IsNullOrEmpty(id)) return false;
        foreach (char c in id)
            if (!char.IsLetterOrDigit(c) && c != '-')
                return false;
        return true;
    }

    private string StoredPath(string id)
    {
        // The id is validated as a bare GUID-shaped token before it ever reaches
        // a path join, so a hostile id cannot escape the quarantine directory.
        if (!IsValidId(id))
            throw new InvalidOperationException("Invalid quarantine id.");
        return Path.Combine(_dir, id + ".quarantined");
    }

    /// <summary>
    /// Streaming hash of a file's current content (SHA-256 hex), with the same
    /// brief retry-on-lock behaviour the store has always used for
    /// watcher-reported files. Used by the scan manager to record a
    /// detection's hash without loading the file into memory.
    /// </summary>
    internal static string HashFileStreaming(string path)
    {
        for (int attempt = 0; ; attempt++)
        {
            try
            {
                using var input = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
                using var hasher = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
                byte[] buffer = new byte[CopyBufferSize];
                int read;
                while ((read = input.Read(buffer, 0, buffer.Length)) > 0)
                    hasher.AppendData(buffer, 0, read);
                return Convert.ToHexString(hasher.GetHashAndReset()).ToLowerInvariant();
            }
            catch (IOException) when (attempt < 4)
            {
                Thread.Sleep(200);
            }
        }
    }

    /// <summary>
    /// Lock/emptiness probe for watcher-reported files: FileInfo.Length plus
    /// a try-open with FileShare.ReadWrite. Replaces the former full
    /// ReadAllBytes probe (P1-020) — no file content is read into memory.
    /// Returns the file length, or -1 when the file cannot be probed yet.
    /// </summary>
    internal static long ProbeFileLength(string path)
    {
        for (int attempt = 0; attempt < 5; attempt++)
        {
            try
            {
                var info = new FileInfo(path);
                if (!info.Exists) return -1;
                using (new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite)) { }
                return info.Length;
            }
            catch (IOException) { Thread.Sleep(200); }
            catch (UnauthorizedAccessException) { return -1; }
        }
        return -1;
    }
}

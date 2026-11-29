using System.Text;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proofs for quarantine (P1-008): Add→Restore roundtrip is
/// byte-identical, stored objects are neutralised, "corrupted quarantine
/// cannot be restored", and "quarantine survives simulated interruption"
/// (journal BEGIN without COMMIT reconciles in both directions; orphaned
/// stored objects are adopted). Interruption cases hand-craft the journal
/// and stored object in the store's own file layout (see QuarantineLayout)
/// and let a fresh QuarantineStore's Load reconcile them.
/// </summary>
public class QuarantineStoreTests
{
    private static byte[] SampleBytes()
    {
        var bytes = new byte[8192];
        for (int i = 0; i < bytes.Length; i++) bytes[i] = (byte)((i * 31 + 7) % 251);
        byte[] marker = Encoding.ASCII.GetBytes("QUARANTINE-TEST-FIXTURE");
        Array.Copy(marker, bytes, marker.Length);
        return bytes;
    }

    [Fact]
    public void Add_Restore_Roundtrip_ReturnsByteIdenticalContent_AndStoredBytesAreNeutralised()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string sourceDir = tmp.Combine("infected");
        Directory.CreateDirectory(sourceDir);
        byte[] content = SampleBytes();
        string source = Path.Combine(sourceDir, "evil.bin");
        File.WriteAllBytes(source, content);

        var store = new QuarantineStore(dataDir);
        var item = store.Add(source, "test detection");

        Assert.False(File.Exists(source)); // original moved into quarantine
        Assert.Equal(Hashing.Sha256Hex(content), item.Sha256);
        Assert.Single(store.List());

        // The stored object must NOT be a directly usable copy of the file.
        string storedPath = Path.Combine(dataDir, "quarantine", item.Id + ".quarantined");
        Assert.True(File.Exists(storedPath));
        Assert.NotEqual(content, File.ReadAllBytes(storedPath));

        Assert.True(store.Restore(item.Id, out string error), error);
        Assert.True(File.Exists(source));
        Assert.Equal(content, File.ReadAllBytes(source));
        Assert.Empty(store.List());
    }

    [Fact]
    public void Restore_OfCorruptedStoredObject_RefusesWithIntegrityError_AndItemRemains()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string sourceDir = tmp.Combine("infected");
        Directory.CreateDirectory(sourceDir);
        string source = Path.Combine(sourceDir, "evil.bin");
        File.WriteAllBytes(source, SampleBytes());

        var store = new QuarantineStore(dataDir);
        var item = store.Add(source, "test detection");

        // Flip one byte in the stored object.
        string storedPath = Path.Combine(dataDir, "quarantine", item.Id + ".quarantined");
        byte[] stored = File.ReadAllBytes(storedPath);
        stored[100] = (byte)(stored[100] ^ 0xFF);
        File.WriteAllBytes(storedPath, stored);

        Assert.False(store.Restore(item.Id, out string error));
        Assert.Contains("Integrity check failed", error);
        // Refused, not dropped: the item stays in the store.
        Assert.Single(store.List());
        Assert.Equal(item.Id, store.List()[0].Id);
    }

    [Fact]
    public void InterruptedAdd_OriginalStillPresent_RollsBack_StoredObjectDiscarded()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string quarantineDir = Path.Combine(dataDir, "quarantine");
        Directory.CreateDirectory(quarantineDir);
        string sourceDir = tmp.Combine("infected");
        Directory.CreateDirectory(sourceDir);

        // Craft the exact state an interrupted Add leaves behind when it
        // died after the journal BEGIN but before deleting the original:
        // BEGIN with no COMMIT, a valid stored object, original present,
        // and no index entry.
        string id = Guid.NewGuid().ToString("N");
        byte[] content = SampleBytes();
        string originalPath = Path.Combine(sourceDir, "victim.bin");
        File.WriteAllBytes(originalPath, content);
        string storedPath = Path.Combine(quarantineDir, id + ".quarantined");
        File.WriteAllBytes(storedPath, QuarantineLayout.Transform(id, content));
        File.WriteAllText(Path.Combine(dataDir, "quarantine-journal.jsonl"),
            QuarantineLayout.JournalBeginLine(id, Hashing.Sha256Hex(content), originalPath) + "\n");

        var store = new QuarantineStore(dataDir); // Load reconciles

        Assert.DoesNotContain(store.List(), i => i.Id == id);
        Assert.True(File.Exists(originalPath));
        Assert.Equal(content, File.ReadAllBytes(originalPath)); // original intact
        Assert.False(File.Exists(storedPath)); // stored object discarded
    }

    [Fact]
    public void InterruptedAdd_OriginalGone_StoredObjectValid_IsAdoptedIntoIndex()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string quarantineDir = Path.Combine(dataDir, "quarantine");
        Directory.CreateDirectory(quarantineDir);

        // The other interruption shape: BEGIN with no COMMIT, the original
        // WAS deleted, and the stored object verifies against the journal
        // hash — the quarantine effectively completed and must be adopted.
        string id = Guid.NewGuid().ToString("N");
        byte[] content = SampleBytes();
        string originalPath = Path.Combine(tmp.Root, "infected", "victim.bin"); // never created
        string storedPath = Path.Combine(quarantineDir, id + ".quarantined");
        File.WriteAllBytes(storedPath, QuarantineLayout.Transform(id, content));
        File.WriteAllText(Path.Combine(dataDir, "quarantine-journal.jsonl"),
            QuarantineLayout.JournalBeginLine(id, Hashing.Sha256Hex(content), originalPath) + "\n");

        var store = new QuarantineStore(dataDir);

        var item = Assert.Single(store.List(), i => i.Id == id);
        Assert.Equal("recovered-interrupted-quarantine", item.Reason);
        Assert.Equal(Hashing.Sha256Hex(content), item.Sha256);
        Assert.Equal(originalPath, item.OriginalPath);
    }

    [Fact]
    public void OrphanStoredObject_WithNoIndexEntry_IsAdoptedAsRecoveredOrphan()
    {
        using var tmp = new TempDir();
        string dataDir = tmp.Combine("data");
        string quarantineDir = Path.Combine(dataDir, "quarantine");
        Directory.CreateDirectory(quarantineDir);

        // A stored object with no journal record and no index entry.
        string id = Guid.NewGuid().ToString("N");
        byte[] content = SampleBytes();
        File.WriteAllBytes(Path.Combine(quarantineDir, id + ".quarantined"),
            QuarantineLayout.Transform(id, content));

        var store = new QuarantineStore(dataDir);

        var item = Assert.Single(store.List(), i => i.Id == id);
        Assert.Equal("recovered-orphan", item.Reason);
        Assert.Equal(Hashing.Sha256Hex(content), item.Sha256);
        Assert.Equal(content.Length, item.SizeBytes);
    }
}

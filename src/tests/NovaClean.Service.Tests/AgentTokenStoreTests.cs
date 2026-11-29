using NovaClean.Service;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.1 regression: AgentTokenStore initialization failure must NEVER
/// fail ServiceCore construction. Owner-PC evidence (v0.9.0): a locked
/// agent-token.txt threw File.ReadAllText out of EnsureExists, out of
/// the AgentTokenStore constructor, out of ServiceCore construction —
/// the ENTIRE service, antivirus included, exited before ScmHost ran.
///
/// These tests deliberately use only the token store's long-standing
/// public API (constructor, Current, Validate, Rotate), so they fail at
/// RUNTIME — not at compile time — against the pre-fix code: the locked
/// and directory cases throw straight out of the constructor there.
/// The Healthy/LastError reporting surface is pinned separately in
/// AgentTokenStoreHealthTests.
/// </summary>
public class AgentTokenStoreTests
{
    private static string NewTempDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "novaclean-tokens-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static void TryDelete(string dir)
    {
        try
        {
            foreach (string f in Directory.EnumerateFiles(dir, "*", SearchOption.AllDirectories))
                File.SetAttributes(f, FileAttributes.Normal);
            Directory.Delete(dir, true);
        }
        catch (Exception) { }
    }

    [Fact]
    public void HealthyStore_CreatesToken_AndPairsExactlyAsBefore()
    {
        string dir = NewTempDir();
        try
        {
            var store = new AgentTokenStore(dir);
            string token = store.Current;
            Assert.Equal(64, token.Length);
            Assert.True(store.Validate(token));
            Assert.False(store.Validate(new string('0', 64)));
            Assert.False(store.Validate(null));
            Assert.False(store.Validate(""));
            // The file on disk holds the DPAPI-protected form, never the
            // plaintext token (P1-005, unchanged by v0.9.1).
            string stored = File.ReadAllText(Path.Combine(dir, "agent-token.txt")).Trim();
            Assert.NotEqual(token, stored);
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void HealthyStore_Rotate_InvalidatesTheOldToken()
    {
        string dir = NewTempDir();
        try
        {
            var store = new AgentTokenStore(dir);
            string oldToken = store.Current;
            store.Rotate();
            string newToken = store.Current;
            Assert.NotEqual(oldToken, newToken);
            Assert.False(store.Validate(oldToken));
            Assert.True(store.Validate(newToken));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void GarbageTokenFile_InWritableDir_SelfHealsWithAFreshToken()
    {
        // The readable-case recovery semantics are UNCHANGED by v0.9.1:
        // corrupt content is replaced with a fresh token, not a failure.
        string dir = NewTempDir();
        try
        {
            File.WriteAllText(Path.Combine(dir, "agent-token.txt"), "this is not a token");
            var store = new AgentTokenStore(dir);
            string token = store.Current;
            Assert.Equal(64, token.Length);
            Assert.True(store.Validate(token));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void LockedTokenFile_ConstructionIsContained_PairingFailsClosed()
    {
        // The exact owner-PC failure shape: the token file exists but
        // cannot be read (locked during permission repair work).
        // Pre-fix this throws out of the constructor.
        string dir = NewTempDir();
        string path = Path.Combine(dir, "agent-token.txt");
        File.WriteAllText(path, new string('a', 64));
        try
        {
            using var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None);
            var store = new AgentTokenStore(dir); // must NOT throw
            Assert.Equal("", store.Current);
            Assert.False(store.Validate(new string('a', 64)));
            Assert.False(store.Validate(new string('b', 64)));
            Assert.False(store.Validate(null));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void TokenPathOccupiedByADirectory_ConstructionIsContained()
    {
        // Deterministic unreadable-and-unwritable shape: the token path
        // is a directory, so the file can neither be read nor replaced.
        string dir = NewTempDir();
        try
        {
            Directory.CreateDirectory(Path.Combine(dir, "agent-token.txt"));
            var store = new AgentTokenStore(dir); // must NOT throw
            Assert.Equal("", store.Current);
            Assert.False(store.Validate(new string('a', 64)));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void ReadOnlyGarbageTokenFile_ConstructionIsContained()
    {
        // Garbage content whose self-heal rewrite cannot replace the
        // read-only file: initialization fails, contained, fail-closed.
        string dir = NewTempDir();
        string path = Path.Combine(dir, "agent-token.txt");
        try
        {
            File.WriteAllText(path, "this is not a token");
            File.SetAttributes(path, FileAttributes.ReadOnly);
            var store = new AgentTokenStore(dir); // must NOT throw
            Assert.Equal("", store.Current);
            Assert.False(store.Validate(new string('a', 64)));
        }
        finally { TryDelete(dir); }
    }

    [Fact]
    public void Rotate_AfterTheLockIsReleased_RecoversPairing()
    {
        // The recovery path: the transient lock goes away, the owner
        // rotates from the local UI, and pairing works again without a
        // service restart.
        string dir = NewTempDir();
        string path = Path.Combine(dir, "agent-token.txt");
        File.WriteAllText(path, new string('a', 64));
        try
        {
            AgentTokenStore store;
            using (var held = new FileStream(path, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                store = new AgentTokenStore(dir);
                Assert.Equal("", store.Current);
            } // lock released here
            store.Rotate(); // must NOT throw
            string token = store.Current;
            Assert.Equal(64, token.Length);
            Assert.True(store.Validate(token));
        }
        finally { TryDelete(dir); }
    }
}

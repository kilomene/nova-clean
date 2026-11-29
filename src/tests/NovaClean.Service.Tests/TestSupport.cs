using System.Security.Cryptography;
using System.Text;

namespace NovaClean.Service.Tests;

/// <summary>A unique temp directory that deletes itself (best effort) on dispose.</summary>
public sealed class TempDir : IDisposable
{
    public string Root { get; }

    public TempDir(string prefix = "novaclean-test-")
    {
        Root = Path.Combine(Path.GetTempPath(), prefix + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(Root);
    }

    public string Combine(params string[] parts)
    {
        string result = Root;
        foreach (string part in parts) result = Path.Combine(result, part);
        return result;
    }

    public void Dispose()
    {
        try { Directory.Delete(Root, recursive: true); } catch (Exception) { /* best effort */ }
    }
}

/// <summary>Hashing helpers shared by the tests.</summary>
public static class Hashing
{
    public static string Sha256Hex(byte[] data) =>
        Convert.ToHexString(SHA256.HashData(data)).ToLowerInvariant();

    public static string Sha256HexOfFile(string path)
    {
        using var stream = File.OpenRead(path);
        return Convert.ToHexString(SHA256.HashData(stream)).ToLowerInvariant();
    }
}

/// <summary>
/// The quarantine store's on-disk transform, reimplemented from
/// QuarantineStore.cs (P1-008b) so tests can hand-craft stored objects and
/// journal records in the store's own file layout: stored bytes are the
/// original bytes XORed with a repeating 32-byte key = SHA-256 of
/// "nova-clean-quarantine:" + item id. The transform is its own inverse.
/// </summary>
public static class QuarantineLayout
{
    public static byte[] Transform(string id, byte[] content)
    {
        byte[] key = SHA256.HashData(Encoding.UTF8.GetBytes("nova-clean-quarantine:" + id));
        var result = (byte[])content.Clone();
        for (int i = 0; i < result.Length; i++)
            result[i] = (byte)(result[i] ^ key[i % key.Length]);
        return result;
    }

    /// <summary>The journal line QuarantineStore writes for a BEGIN record.</summary>
    public static string JournalBeginLine(string id, string sha256, string originalPath)
    {
        string at = DateTimeOffset.UtcNow.ToString("o");
        return "{\"op\":\"BEGIN\",\"id\":\"" + id + "\",\"sha256\":\"" + sha256 +
               "\",\"originalPath\":" + System.Text.Json.JsonSerializer.Serialize(originalPath) +
               ",\"atUtc\":\"" + at + "\"}";
    }
}

/// <summary>
/// Scripted fake engine for ScanManager tests (P1-009/P1-010 seam:
/// EngineBridge.ScanFile is virtual and ScanManager has an internal
/// constructor accepting a substitute bridge).
///
/// EngineBridge.Available is NOT virtual — it is derived from the engine
/// path resolved in the base constructor — so the fake places a dummy
/// file at the &lt;serviceDir&gt;\nova-clean-engine.exe candidate path to
/// make the bridge report Available. The dummy is never executed:
/// ScanFile is overridden and answers from the script.
/// </summary>
public sealed class FakeEngineBridge : EngineBridge
{
    private readonly Func<string, CancellationToken, FileVerdict> _handler;

    public FakeEngineBridge(Func<string, CancellationToken, FileVerdict> handler)
        : base(CreateEngineDir())
    {
        _handler = handler;
    }

    private static string CreateEngineDir()
    {
        string dir = Path.Combine(Path.GetTempPath(), "novaclean-fake-engine-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        File.WriteAllText(Path.Combine(dir, "nova-clean-engine.exe"),
            "fake engine placeholder - never executed; ScanFile is overridden");
        return dir;
    }

    public override FileVerdict ScanFile(string path, CancellationToken ct) => _handler(path, ct);

    public override FileVerdict ScanFile(string path) => _handler(path, CancellationToken.None);
}

/// <summary>
/// Locates the NovaClean.StubEngine build output and installs it inside a
/// temp service dir — &lt;serviceDir&gt;\nova-clean-engine.exe is one of
/// the exact candidate paths EngineBridge resolves. The stub's assembly
/// name IS "nova-clean-engine" (a .NET apphost has its target dll name
/// embedded at build time, so a renamed apphost would still launch the
/// original dll name); the framework-dependent output set (apphost exe,
/// dll, deps.json, runtimeconfig.json) is therefore copied AS-IS, with no
/// renaming anywhere.
/// </summary>
public static class StubEngineInstaller
{
    // The stub's managed dll is the location marker: its name is identical
    // on every OS, unlike the apphost (nova-clean-engine.exe on Windows,
    // extensionless on Linux).
    private static bool HasStubSet(string dir) =>
        File.Exists(Path.Combine(dir, "nova-clean-engine.dll"));

    public static string LocateStubEngineOutput()
    {
        // Preferred: the set the test csproj copies beside the test assembly.
        string beside = Path.Combine(AppContext.BaseDirectory, "StubEngine");
        if (HasStubSet(beside)) return beside;

        // Fallback: the stub project's own bin output. Walk up from the
        // test assembly (…\NovaClean.Service.Tests\bin\<cfg>\net8.0-windows)
        // to src\tests, which also contains the NovaClean.StubEngine project.
        string configuration = new DirectoryInfo(AppContext.BaseDirectory).Parent?.Name ?? "Release";
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir != null; i++)
        {
            string candidate = Path.Combine(dir.FullName, "NovaClean.StubEngine", "bin", configuration, "net8.0");
            if (HasStubSet(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new DirectoryNotFoundException(
            "NovaClean.StubEngine output was not found beside the test assembly or in the stub project's bin folder.");
    }

    /// <summary>Copies the stub set into <paramref name="serviceDir"/> unchanged and returns the engine exe path.</summary>
    public static string InstallAsEngine(string serviceDir)
    {
        string src = LocateStubEngineOutput();
        Directory.CreateDirectory(serviceDir);
        // The apphost file name differs by OS (nova-clean-engine.exe on
        // Windows, extensionless elsewhere); on the Windows test runner it
        // is the .exe EngineBridge looks for. Everything is copied as-is.
        string apphost = File.Exists(Path.Combine(src, "nova-clean-engine.exe"))
            ? "nova-clean-engine.exe" : "nova-clean-engine";
        CopyAsIs(src, apphost, serviceDir);
        CopyAsIs(src, "nova-clean-engine.dll", serviceDir);
        CopyAsIs(src, "nova-clean-engine.deps.json", serviceDir);
        CopyAsIs(src, "nova-clean-engine.runtimeconfig.json", serviceDir);
        return Path.Combine(serviceDir, "nova-clean-engine.exe");
    }

    private static void CopyAsIs(string srcDir, string name, string dstDir)
    {
        string src = Path.Combine(srcDir, name);
        if (File.Exists(src)) File.Copy(src, Path.Combine(dstDir, name), overwrite: true);
    }
}

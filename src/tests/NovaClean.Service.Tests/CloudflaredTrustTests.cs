using System.Text;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proof: "tunnel executable verification rejects untrusted binary"
/// (P1-006). CloudflaredTrust.Verify requires BOTH an admin-installed
/// SHA-256 manifest matching the binary AND a valid Authenticode
/// signature. Each missing leg must reject.
/// </summary>
public class CloudflaredTrustTests
{
    private static string WriteDummyExe(TempDir tmp, string name = "cloudflared.exe")
    {
        string path = tmp.Combine(name);
        File.WriteAllBytes(path, Encoding.ASCII.GetBytes("MZ dummy unsigned executable stand-in for tests"));
        return path;
    }

    [Fact]
    public void Verify_MissingManifest_ReturnsFalse()
    {
        using var tmp = new TempDir();
        string exe = WriteDummyExe(tmp);
        string manifest = tmp.Combine("cloudflared.sha256"); // never written

        Assert.False(CloudflaredTrust.Verify(exe, manifest, out string reason));
        Assert.Contains("manifest", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_ManifestWithWrongHash_ReturnsFalse()
    {
        using var tmp = new TempDir();
        string exe = WriteDummyExe(tmp);
        string manifest = tmp.Combine("cloudflared.sha256");
        // A well-formed SHA-256 — of something else entirely.
        File.WriteAllText(manifest, Hashing.Sha256Hex(Encoding.ASCII.GetBytes("not the dummy exe")));

        Assert.False(CloudflaredTrust.Verify(exe, manifest, out string reason));
        Assert.Contains("mismatch", reason, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Verify_CorrectHashButUnsignedDummy_ReturnsFalse()
    {
        using var tmp = new TempDir();
        string exe = WriteDummyExe(tmp);
        string manifest = tmp.Combine("cloudflared.sha256");
        // The manifest carries the dummy's CORRECT SHA-256 (computed here),
        // so only the Authenticode leg can reject it — and it must.
        File.WriteAllText(manifest, Hashing.Sha256HexOfFile(exe));

        Assert.False(CloudflaredTrust.Verify(exe, manifest, out string reason));
        Assert.Contains("sign", reason, StringComparison.OrdinalIgnoreCase);
    }
}

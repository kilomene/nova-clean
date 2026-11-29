using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using NovaClean.Ipc;

namespace NovaClean.Service;

/// <summary>
/// Phase 4 §4: SELF-PROTECTION by integrity verification. On the first
/// service start after install, the service records a baseline of
/// SHA-256 hashes for its own critical files (service executable +
/// assembly, IPC assembly, the Rust engine, the desktop executable +
/// assembly, and the installed definitions package) in
/// &lt;dataDir&gt;\integrity-baseline.json. The baseline is itself
/// HMAC-SHA256-protected with the same machine key that protects
/// state.json (state-integrity.key, guarded by the Phase 1 data-dir
/// DACL: SYSTEM + Administrators only). On every later start the files
/// are re-hashed and compared:
///
///   - every entry matches            → status "ok"
///   - a file is missing or differs   → status "tamper-detected", the
///     entries are named, a SECURITY event is logged, and health reports
///     the service as degraded
///   - the baseline's own HMAC fails  → "tamper-detected" (the baseline
///     is NOT silently recreated — an owner/administrator recovers by
///     deleting the baseline file after verifying the installation, and
///     the next start records a fresh baseline)
///
/// Scope, stated honestly: this DETECTS unauthorized modification of the
/// product's files after the baseline exists. It does not hide the
/// service, hook or block anything, and it does not prevent an
/// administrator from modifying or uninstalling NOVA Clean — nor should
/// it. The baseline is established at first start (trust-on-first-use
/// within the ACL-protected data dir); the definitions package carries
/// its own independent Ed25519 signature, verified by the engine.
/// </summary>
public sealed class SelfProtection
{
    private sealed class BaselineEntry
    {
        public string Role { get; set; } = "";
        public string Path { get; set; } = "";
        public string Sha256 { get; set; } = "";
        public long Size { get; set; }
    }

    private sealed class BaselineFile
    {
        public List<BaselineEntry> Entries { get; set; } = new List<BaselineEntry>();
        public DateTimeOffset CreatedAtUtc { get; set; }
    }

    // The stored form mirrors StateStore's proven pattern:
    // { "payload": <baseline>, "integrity": "<HMAC over the payload's
    // exact stored text>" } — verification never depends on
    // re-serialization producing byte-identical JSON.

    private readonly string _dataDir;
    private readonly string _serviceDir;
    private readonly string _baselinePath;

    public string Status { get; private set; } = "not-run";
    public string Detail { get; private set; } = "Self-protection verification has not run yet.";
    public string[] TamperedEntries { get; private set; } = Array.Empty<string>();
    public int CheckedCount { get; private set; }
    public DateTimeOffset? LastCheckUtc { get; private set; }

    public SelfProtection(string dataDir, string serviceDir)
    {
        _dataDir = dataDir;
        _serviceDir = serviceDir;
        _baselinePath = Path.Combine(dataDir, "integrity-baseline.json");
    }

    /// <summary>The files under protection, resolved against the install layout.</summary>
    internal List<(string Role, string Path)> ProtectedFiles()
    {
        string parent = Directory.GetParent(_serviceDir)?.FullName ?? _serviceDir;
        var files = new List<(string, string)>
        {
            ("service-executable", Path.Combine(_serviceDir, "NovaCleanService.exe")),
            ("service-assembly", Path.Combine(_serviceDir, "NovaCleanService.dll")),
            ("ipc-assembly", Path.Combine(_serviceDir, "NovaClean.Ipc.dll")),
            ("engine", Path.Combine(_serviceDir, "engine", "nova-clean-engine.exe")),
            ("desktop-executable", Path.Combine(parent, "NovaClean.exe")),
            ("desktop-assembly", Path.Combine(parent, "NovaClean.dll")),
            ("definitions-package", Path.Combine(_dataDir, "definitions", "defs.db")),
            // Phase 5: the recovery environment's components are verified
            // like every other product file (and additionally against the
            // build-generated recovery-manifest.txt by the recovery CLI's
            // verify-components command).
            ("recovery-executable", Path.Combine(parent, "recovery", "NovaClean.Recovery.exe")),
            ("recovery-manifest", Path.Combine(parent, "recovery", "recovery-manifest.txt")),
        };
        return files;
    }

    /// <summary>Creates the baseline when absent; verifies against it when present. Never throws.</summary>
    public void VerifyAtStartup()
    {
        try
        {
            LastCheckUtc = DateTimeOffset.UtcNow;
            if (!File.Exists(_baselinePath))
            {
                var entries = new List<BaselineEntry>();
                foreach (var (role, path) in ProtectedFiles())
                {
                    if (!File.Exists(path)) continue;
                    entries.Add(new BaselineEntry
                    {
                        Role = role,
                        Path = path,
                        Sha256 = QuarantineStore.HashFileStreaming(path),
                        Size = new FileInfo(path).Length
                    });
                }
                var baseline = new BaselineFile { Entries = entries, CreatedAtUtc = DateTimeOffset.UtcNow };
                WriteBaseline(baseline);
                Status = "baseline-created";
                CheckedCount = entries.Count;
                Detail = "Integrity baseline recorded for " + entries.Count +
                    " product file(s). Later starts verify against it.";
                return;
            }

            var stored = ReadBaseline(out bool hmacOk);
            if (stored == null)
            {
                Status = "tamper-detected";
                Detail = "The integrity baseline exists but could not be parsed. It was NOT recreated. " +
                    "Recovery: verify the installation, delete integrity-baseline.json, and restart the service.";
                TamperedEntries = new[] { "integrity-baseline.json (unparseable)" };
                return;
            }
            if (!hmacOk)
            {
                Status = "tamper-detected";
                Detail = "The integrity baseline's own HMAC verification FAILED — the baseline itself was modified. " +
                    "It was NOT recreated. Recovery: verify the installation, delete integrity-baseline.json, and restart the service.";
                TamperedEntries = new[] { "integrity-baseline.json (HMAC mismatch)" };
                return;
            }
            var tampered = new List<string>();
            foreach (var entry in stored.Entries)
            {
                CheckedCount++;
                if (!File.Exists(entry.Path))
                {
                    tampered.Add(entry.Role + " (missing: " + entry.Path + ")");
                    continue;
                }
                string hash = QuarantineStore.HashFileStreaming(entry.Path);
                if (!string.Equals(hash, entry.Sha256, StringComparison.OrdinalIgnoreCase))
                    tampered.Add(entry.Role + " (hash mismatch: " + entry.Path + ")");
            }
            TamperedEntries = tampered.ToArray();
            if (tampered.Count > 0)
            {
                Status = "tamper-detected";
                Detail = tampered.Count + " protected file(s) differ from the recorded baseline: " +
                    string.Join("; ", tampered) + ".";
            }
            else
            {
                Status = "ok";
                Detail = "All " + CheckedCount + " protected file(s) match the integrity baseline recorded " +
                    stored.CreatedAtUtc.ToString("u") + ".";
            }
        }
        catch (Exception ex)
        {
            Status = "unavailable";
            Detail = "Self-protection verification could not run: " + ex.Message;
        }
    }

    private void WriteBaseline(BaselineFile baseline)
    {
        string payloadJson = JsonSerializer.Serialize(baseline, JsonOptions.Default);
        string wrapped = "{\"payload\":" + payloadJson + ",\"integrity\":\"" + ComputeHmac(payloadJson) + "\"}";
        string tmp = _baselinePath + ".tmp";
        File.WriteAllText(tmp, wrapped);
        File.Move(tmp, _baselinePath, true);
    }

    private BaselineFile? ReadBaseline(out bool hmacOk)
    {
        hmacOk = false;
        try
        {
            string text = File.ReadAllText(_baselinePath);
            using var doc = JsonDocument.Parse(text);
            var root = doc.RootElement;
            if (root.ValueKind != JsonValueKind.Object
                || !root.TryGetProperty("payload", out var payloadElement)
                || !root.TryGetProperty("integrity", out var integrityElement)
                || integrityElement.ValueKind != JsonValueKind.String)
                return null;
            string payloadJson = payloadElement.GetRawText();
            string expected = integrityElement.GetString() ?? "";
            string actual = ComputeHmac(payloadJson);
            hmacOk = CryptographicOperations.FixedTimeEquals(
                Encoding.ASCII.GetBytes(actual), Encoding.ASCII.GetBytes(expected));
            return JsonSerializer.Deserialize<BaselineFile>(payloadJson, JsonOptions.Default);
        }
        catch (Exception) { return null; }
    }

    private string ComputeHmac(string payloadJson)
    {
        using var hmac = new HMACSHA256(LoadKey());
        return Convert.ToHexString(hmac.ComputeHash(Encoding.UTF8.GetBytes(payloadJson))).ToLowerInvariant();
    }

    /// <summary>The state-integrity machine key — the SAME key file
    /// StateStore protects state.json with. Load-or-create with identical
    /// semantics to StateStore.LoadOrCreateKey: on a first start, state.json
    /// may not exist yet, so StateStore has not created the key; whoever
    /// needs it first creates it (startup is sequential, so the two never
    /// race), and both components read the same bytes thereafter.</summary>
    private byte[] LoadKey()
    {
        string keyPath = Path.Combine(_dataDir, "state-integrity.key");
        if (File.Exists(keyPath))
        {
            byte[] key = File.ReadAllBytes(keyPath);
            if (key.Length == 32) return key;
        }
        byte[] fresh = RandomNumberGenerator.GetBytes(32);
        File.WriteAllBytes(keyPath, fresh);
        return fresh;
    }
}

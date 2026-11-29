using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 6 §4 contract tests: the Inno Setup script is part of the
/// product's security surface, so its declarations are tested like code.
///
/// The uninstall contract is the one that bit in the Phase 6 audit: the
/// service creates thirteen root-level files in %ProgramData%\NovaClean,
/// but [UninstallDelete] named only seven of them — quarantine-journal,
/// protection-incidents, integrity-baseline, recovery-state and
/// scan-checkpoint would have survived every uninstall forever. The
/// thirteenth, monitor-state.json, escaped the audit and was caught by
/// the release gate's own uninstall check (v0.7.0 attempt 5) — the
/// user-mode monitor writes it, and the audit had only covered the
/// store classes. This test pins the full inventory (audited against
/// the service's data-dir writes) to the installer script, so the two
/// cannot drift apart again.
///
/// The repo files are located by walking up from the test assembly
/// directory; in CI the checkout layout guarantees they are found.
/// </summary>
public sealed class Phase6InstallerContractTests
{
    private static string FindRepoFile(string relative)
    {
        var dir = new DirectoryInfo(AppContext.BaseDirectory);
        for (int i = 0; i < 10 && dir != null; i++)
        {
            string candidate = Path.Combine(dir.FullName, relative);
            if (File.Exists(candidate)) return candidate;
            dir = dir.Parent;
        }
        throw new FileNotFoundException("Could not locate " + relative + " above " + AppContext.BaseDirectory);
    }

    private static string IssText()
    {
        return File.ReadAllText(FindRepoFile(Path.Combine("src", "installer", "nova-clean.iss")));
    }

    /// <summary>Every root-level file the service is known to create in the data dir.</summary>
    private static readonly string[] DataDirRootFiles =
    {
        "state.json", "events.jsonl", "agent-audit.jsonl", "agent-token.txt",
        "quarantine-index.json", "quarantine-journal.jsonl",
        "protection-incidents.jsonl", "integrity-baseline.json",
        "recovery-state.json", "state-integrity.key", "owner.sid",
        "scan-checkpoint.json", "monitor-state.json"
    };

    [Fact]
    public void UninstallDelete_CoversEveryDataDirRootFile()
    {
        string iss = IssText();
        foreach (string file in DataDirRootFiles)
        {
            Assert.Contains("{commonappdata}\\NovaClean\\" + file, iss);
        }
    }

    [Fact]
    public void UninstallDelete_CoversEveryPolicySubdirectoryExceptQuarantine()
    {
        string iss = IssText();
        // DataDirSecurity.PolicySubdirectories = quarantine, logs, updates,
        // tunnel, definitions. Quarantine CONTENTS are kept by default
        // (owner's explicit choice in the uninstall prompt); every other
        // policy subdirectory is deleted unconditionally.
        foreach (string sub in new[] { "logs", "updates", "tunnel", "definitions" })
        {
            Assert.Contains("{commonappdata}\\NovaClean\\" + sub, iss);
        }
    }

    [Fact]
    public void Installer_DeclaresElevationArchAndMinVersion()
    {
        string iss = IssText();
        Assert.Contains("PrivilegesRequired=admin", iss);
        Assert.Contains("ArchitecturesAllowed=x64compatible", iss);
        Assert.Contains("MinVersion=10.0", iss);
    }

    [Fact]
    public void Installer_BundlesCloudflaredAsOptionalComponentWithManifest()
    {
        string iss = IssText();
        Assert.Contains("Name: \"cloudflared\"", iss);
        Assert.Contains("build\\cloudflared\\cloudflared.exe", iss);
        Assert.Contains("build\\cloudflared\\cloudflared.sha256", iss);
        // The ONE location the tunnel supervisor accepts is the service's
        // own folder (it resolves from the service base directory) — the
        // first v0.7.0 gate attempt installed it at {app}\cloudflared and
        // the supervisor reported not-configured. Pin the match here.
        Assert.Contains("{app}\\service\\cloudflared", iss);
    }

    [Fact]
    public void CloudflaredPin_IsCompleteAndWellFormed()
    {
        string pin = File.ReadAllText(FindRepoFile(Path.Combine("src", "installer", "cloudflared.pin.txt")));
        var fields = new Dictionary<string, string>();
        foreach (string line in pin.Split('\n'))
        {
            string t = line.Trim();
            if (t.Length == 0 || t.StartsWith("#")) continue;
            int eq = t.IndexOf('=');
            if (eq > 0) fields[t.Substring(0, eq).Trim()] = t.Substring(eq + 1).Trim();
        }
        foreach (string key in new[] { "version", "asset", "url", "sha256", "size", "signer", "license", "source" })
            Assert.True(fields.ContainsKey(key) && fields[key].Length > 0, "cloudflared.pin.txt is missing field: " + key);
        Assert.Equal(64, fields["sha256"].Length);
        Assert.All(fields["sha256"], c => Assert.True(Uri.IsHexDigit(c)));
        Assert.StartsWith("https://github.com/cloudflare/cloudflared/releases/download/", fields["url"]);
        Assert.Contains(fields["version"], fields["url"]);
        Assert.Equal("Apache-2.0", fields["license"]);
    }
}

using System.Diagnostics;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// §10 proofs for the engine bridge (P1-009): "scan timeout terminates the
/// scan" and a chatty engine cannot deadlock the caller. These run the
/// REAL EngineBridge against the NovaClean.StubEngine test double,
/// installed as nova-clean-engine.exe in a temp service dir (one of the
/// bridge's own resolution candidates). EngineBridge's scan-file timeout
/// is 30 s (see RunForOutputAsync call in ScanFile), so the timeout test
/// legitimately takes ~30 s on the Windows runner.
/// </summary>
public class EngineBridgeTimeoutTests
{
    private static EngineBridge BridgeOverStub(TempDir tmp, string stubMode)
    {
        string serviceDir = tmp.Combine("service");
        StubEngineInstaller.InstallAsEngine(serviceDir);
        Environment.SetEnvironmentVariable("NOVACLEAN_STUB_MODE", stubMode);
        return new EngineBridge(serviceDir);
    }

    [Fact]
    public void StubEngine_DefaultMode_ReturnsCleanVerdict()
    {
        using var tmp = new TempDir();
        try
        {
            var bridge = BridgeOverStub(tmp, "");
            Assert.True(bridge.Available);
            var verdict = bridge.ScanFile(tmp.Combine("anything.bin"));
            Assert.Equal("clean", verdict.Verdict);
        }
        finally { Environment.SetEnvironmentVariable("NOVACLEAN_STUB_MODE", null); }
    }

    [Fact]
    public void StubEngine_FloodMode_StderrFloodDoesNotDeadlock()
    {
        using var tmp = new TempDir();
        try
        {
            // The stub writes ~5 MB to stderr before answering. A bridge
            // that reads stdout to completion before draining stderr
            // deadlocks on the pipe buffer; EngineBridge drains both
            // streams asynchronously from process start (P1-009).
            var bridge = BridgeOverStub(tmp, "flood");
            var sw = Stopwatch.StartNew();
            var verdict = bridge.ScanFile(tmp.Combine("anything.bin"));
            sw.Stop();
            Assert.Equal("clean", verdict.Verdict);
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(25),
                "flood-mode scan took " + sw.Elapsed + " (deadlock suspected)");
        }
        finally { Environment.SetEnvironmentVariable("NOVACLEAN_STUB_MODE", null); }
    }

    [Fact]
    public void StubEngine_SleepMode_ScanFileTimesOutWithinBoundedTime()
    {
        using var tmp = new TempDir();
        try
        {
            // The stub sleeps 120 s; the bridge's 30 s timeout must kill
            // the process tree and surface a "timeout" verdict — never a
            // clean result, never a hang.
            var bridge = BridgeOverStub(tmp, "sleep");
            var sw = Stopwatch.StartNew();
            var verdict = bridge.ScanFile(tmp.Combine("anything.bin"));
            sw.Stop();
            Assert.Equal("timeout", verdict.Verdict);
            Assert.True(verdict.IsTimeoutOrCancelled);
            // Bounded: the 30 s bridge timeout plus generous kill slack.
            Assert.True(sw.Elapsed < TimeSpan.FromSeconds(75),
                "timeout path took " + sw.Elapsed);
            Assert.True(sw.Elapsed > TimeSpan.FromSeconds(20),
                "returned after only " + sw.Elapsed + " — the 30 s timeout did not govern the call");
        }
        finally { Environment.SetEnvironmentVariable("NOVACLEAN_STUB_MODE", null); }
    }
}

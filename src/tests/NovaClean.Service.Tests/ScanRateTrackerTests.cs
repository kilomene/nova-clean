using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// v0.9.2 proof for the measured scan rate (ScanRateTracker): the rate
/// shown on the Scan Running screen is computed from real progress
/// samples over a rolling window, and the edges the owner could hit
/// (a scan that just started, a count that has not moved) yield NO
/// rate, so the screen says it is still measuring instead of showing
/// an invented figure.
/// </summary>
public class ScanRateTrackerTests
{
    private static readonly DateTimeOffset T0 = new(2026, 11, 30, 0, 0, 0, TimeSpan.Zero);

    private static ScanRateTracker Fed(params (double Seconds, long Count)[] samples)
    {
        var tracker = new ScanRateTracker();
        foreach (var (seconds, count) in samples)
            tracker.AddSample(T0.AddSeconds(seconds), count);
        return tracker;
    }

    [Fact]
    public void Rate_FromTwoSamples_IsCountDeltaOverTimeDelta()
    {
        var tracker = Fed((0, 0), (10, 1000));
        Assert.True(tracker.TryGetRate(out double rate));
        Assert.Equal(100, rate, precision: 6);
    }

    [Fact]
    public void Rate_ZeroElapsed_ShowsNoRate()
    {
        // Two observations at the same instant: no time has passed, so
        // no rate exists, however many files the second one claims.
        var tracker = Fed((0, 0), (0, 500));
        Assert.False(tracker.TryGetRate(out _));
    }

    [Fact]
    public void Rate_ZeroCountDelta_ShowsNoRate()
    {
        // Time passed but the scanned count never moved: the honest
        // answer is no rate yet, not zero and not a guess.
        var tracker = Fed((0, 100), (10, 100));
        Assert.False(tracker.TryGetRate(out _));
    }

    [Fact]
    public void Rate_SingleSample_ShowsNoRate()
    {
        var tracker = Fed((0, 100));
        Assert.False(tracker.TryGetRate(out _));
    }

    [Fact]
    public void Rate_SpanShorterThanTheMinimum_ShowsNoRate()
    {
        var tracker = Fed((0, 0), (1, 100));
        Assert.False(tracker.TryGetRate(out _));
    }

    [Fact]
    public void Rate_RollingWindow_UsesTheInWindowBaseline()
    {
        // 100/s for 10 s, then a slow stretch, then 200/s for the last
        // 10 s. At t=50 the 30 s window covers [20, 50]; the oldest
        // recorded sample inside it is t=40, so the rate is the last
        // segment's 200/s, not the whole history's 80/s.
        var tracker = Fed((0, 0), (10, 1000), (40, 2000), (50, 4000));
        Assert.True(tracker.TryGetRate(out double rate));
        Assert.Equal(200, rate, precision: 6);
    }

    [Fact]
    public void Rate_SparseTrickle_FallsBackToTheOldestSample()
    {
        // Nothing recorded inside the window except the newest point:
        // the rate comes from the longest real span available.
        var tracker = Fed((0, 0), (100, 5000));
        Assert.True(tracker.TryGetRate(out double rate));
        Assert.Equal(50, rate, precision: 6);
    }

    [Fact]
    public void Rate_ThrottledFeeds_StillMeasure()
    {
        // Progress callbacks arrive far more often than the sample
        // interval (the scan loop reports per file). Feeding every
        // 100 ms at a true 100 files/s must still measure 100/s.
        var tracker = new ScanRateTracker();
        for (int i = 0; i <= 50; i++)
            tracker.AddSample(T0.AddMilliseconds(i * 100), i * 10);
        Assert.True(tracker.TryGetRate(out double rate));
        Assert.Equal(100, rate, precision: 6);
    }

    [Fact]
    public void Rate_CountGoingBackwards_RestartsTheWindow()
    {
        var tracker = Fed((0, 1000), (10, 2000));
        tracker.AddSample(T0.AddSeconds(20), 500); // a different scan's counters
        tracker.AddSample(T0.AddSeconds(30), 1500);
        Assert.True(tracker.TryGetRate(out double rate));
        Assert.Equal(100, rate, precision: 6);
    }

    [Fact]
    public void Eta_FromRateAndRemainingCount()
    {
        double? eta = ScanRateTracker.EstimateRemainingSeconds(100, filesScanned: 500, filesTotal: 1500);
        Assert.True(eta.HasValue);
        Assert.Equal(10.0, eta.Value);
    }

    [Fact]
    public void Eta_UnknownTotal_IsNull()
    {
        // A total of 0 means "not known yet" in the scan status.
        Assert.Null(ScanRateTracker.EstimateRemainingSeconds(100, filesScanned: 500, filesTotal: 0));
    }

    [Fact]
    public void Eta_NoRate_IsNull()
    {
        Assert.Null(ScanRateTracker.EstimateRemainingSeconds(null, filesScanned: 500, filesTotal: 1500));
        Assert.Null(ScanRateTracker.EstimateRemainingSeconds(0, filesScanned: 500, filesTotal: 1500));
    }

    [Fact]
    public void Eta_CompleteOrOverrun_IsZero_NeverNegative()
    {
        Assert.Equal(0.0, ScanRateTracker.EstimateRemainingSeconds(100, filesScanned: 1500, filesTotal: 1500)!.Value);
        Assert.Equal(0.0, ScanRateTracker.EstimateRemainingSeconds(100, filesScanned: 1600, filesTotal: 1500)!.Value);
    }
}

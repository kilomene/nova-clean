namespace NovaClean.Service;

/// <summary>
/// v0.9.2: the measured scan rate (files per second), computed from
/// REAL scan progress samples over a rolling window — display honesty
/// for the Scan Running screen, whose bare file count left the owner
/// with "a Full Scan over 592,606 files feels kinda slow" and no
/// number to judge it by. The tracker never fabricates: until it holds
/// samples spanning at least <see cref="MinimumSpan"/> with a positive
/// file count between them, it reports NO rate (the UI then says the
/// rate is still being measured). Zero elapsed time between samples
/// and a zero count delta both yield no rate, by construction.
///
/// Samples are throttled: a recorded sample is kept at most once per
/// <see cref="SampleInterval"/>, while the very latest observation is
/// always retained separately, so the rate's "now" end is current even
/// between recorded samples. The window baseline is the oldest
/// recorded sample inside the window, falling back to the oldest
/// recorded sample when the window holds nothing older than the
/// newest point itself (a sparse trickle).
/// </summary>
public sealed class ScanRateTracker
{
    /// <summary>Rolling window the rate is measured over.</summary>
    public static readonly TimeSpan Window = TimeSpan.FromSeconds(30);

    /// <summary>Shortest sample span a rate may be computed from. Below this, the honest answer is "still measuring".</summary>
    public static readonly TimeSpan MinimumSpan = TimeSpan.FromSeconds(2);

    /// <summary>Minimum spacing between recorded samples.</summary>
    public static readonly TimeSpan SampleInterval = TimeSpan.FromMilliseconds(500);

    private readonly object _lock = new object();
    private readonly List<(DateTimeOffset At, long Count)> _samples = new List<(DateTimeOffset, long)>();
    private (DateTimeOffset At, long Count)? _latest;

    /// <summary>Clears every sample (a new scan starts measuring from nothing).</summary>
    public void Reset()
    {
        lock (_lock)
        {
            _samples.Clear();
            _latest = null;
        }
    }

    /// <summary>Feeds one real progress observation: the scan's cumulative files-scanned count at a moment in time.</summary>
    public void AddSample(DateTimeOffset now, long filesScanned)
    {
        lock (_lock)
        {
            if (_latest is { } latest && filesScanned < latest.Count)
            {
                // The count went backwards (a different scan's counters
                // without a Reset): restart the window rather than
                // report a nonsense rate.
                _samples.Clear();
                _latest = null;
            }
            _latest = (now, filesScanned);
            if (_samples.Count == 0 || now - _samples[_samples.Count - 1].At >= SampleInterval)
                _samples.Add((now, filesScanned));
            // Prune samples far outside the window, keeping the newest
            // one before the window edge as a fallback baseline.
            while (_samples.Count > 2 && _samples[1].At < now - Window)
                _samples.RemoveAt(0);
        }
    }

    /// <summary>
    /// The measured rate in files per second, or false when it cannot
    /// be computed yet: fewer than two distinct observation points, a
    /// span shorter than <see cref="MinimumSpan"/> (zero elapsed
    /// included), or a count that has not moved (zero count delta).
    /// </summary>
    public bool TryGetRate(out double filesPerSecond)
    {
        lock (_lock)
        {
            filesPerSecond = 0;
            if (_latest is not { } newest || _samples.Count == 0) return false;
            // Baseline: the oldest recorded sample inside the window.
            // When the only in-window point is the newest observation
            // itself (a sparse trickle), fall back to the oldest
            // recorded sample: a longer real span beats no measurement.
            var edge = newest.At - Window;
            (DateTimeOffset At, long Count) baseline = _samples[0];
            foreach (var sample in _samples)
            {
                if (sample.At >= edge) { baseline = sample; break; }
            }
            if (baseline.At == newest.At && _samples[0].At < baseline.At)
                baseline = _samples[0];
            TimeSpan span = newest.At - baseline.At;
            if (span < MinimumSpan) return false;
            long delta = newest.Count - baseline.Count;
            if (delta <= 0) return false;
            filesPerSecond = delta / span.TotalSeconds;
            return true;
        }
    }

    /// <summary>
    /// Estimated seconds remaining from a measured rate and the
    /// remaining file count. Null when the rate is unknown or not
    /// positive, or when the scan's total is not known yet (a total of
    /// 0 means exactly that in ScanStatusResult) — the UI shows no
    /// estimate rather than an invented one. A finished or overrun
    /// count yields 0, never a negative estimate.
    /// </summary>
    public static double? EstimateRemainingSeconds(double? rateFilesPerSecond, long filesScanned, long filesTotal)
    {
        if (rateFilesPerSecond is not double rate || rate <= 0) return null;
        if (filesTotal <= 0) return null;
        long remaining = filesTotal - filesScanned;
        if (remaining <= 0) return 0;
        return remaining / rate;
    }
}

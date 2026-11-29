namespace NovaClean.Service;

/// <summary>
/// The Phase 3 §3 final-status vocabulary, computed from measured coverage
/// — never from optimism. Exactly one label applies, by this priority:
///
///  1. cancelled               → "&lt;Mode&gt; scan cancelled"
///  2. verification required   → "Verification required"
///     (a detection's file changed while it was being scanned, or the
///     quarantine integrity check failed — results exist but cannot be
///     fully trusted yet)
///  3. threats remediated      → "Threats remediated"
///     (detections &gt; 0 and every detection was quarantined)
///  4. threats detected        → "Threats detected"
///  5. incomplete              → "&lt;Mode&gt; scan incomplete"
///     (enumeration was truncated, or some files could only be partially
///     analyzed — coverage is knowingly not whole)
///  6. inaccessible files      → "&lt;Mode&gt; scan completed with inaccessible files"
///     (files the engine could not read — locked, denied, vanished — or
///     directories the walk could not enter)
///  7. exclusions/skips        → "&lt;Mode&gt; scan completed with exclusions"
///  8. otherwise               → "&lt;Mode&gt; scan completed"
///
/// "Completed" (8) is reachable ONLY with complete measured coverage: no
/// truncation, nothing partial, nothing inaccessible, nothing excluded or
/// skipped. A scan that found threats but covered everything reports the
/// threat label (3/4), which outranks the coverage labels because it is
/// the fact the owner must act on; the coverage numbers themselves are
/// always in the report alongside the label.
/// </summary>
public static class ScanFinalStatus
{
    /// <summary>The label prefix for a mode: "Full scan" | "Quick scan" | "Custom scan".</summary>
    public static string ModePrefix(string mode) => mode switch
    {
        "full" => "Full scan",
        "quick" => "Quick scan",
        "custom" => "Custom scan",
        _ => "Scan"
    };

    public static string Compute(
        string mode,
        bool cancelled,
        int detections,
        int quarantined,
        bool verificationRequired,
        bool enumerationTruncated,
        long filesPartiallyAnalyzed,
        long filesInaccessible,
        long directoriesInaccessible,
        bool exclusionsApplied)
    {
        string prefix = ModePrefix(mode);
        if (cancelled) return prefix + " cancelled";
        if (verificationRequired) return "Verification required";
        if (detections > 0 && quarantined >= detections) return "Threats remediated";
        if (detections > 0) return "Threats detected";
        if (enumerationTruncated || filesPartiallyAnalyzed > 0) return prefix + " incomplete";
        if (filesInaccessible > 0 || directoriesInaccessible > 0) return prefix + " completed with inaccessible files";
        if (exclusionsApplied) return prefix + " completed with exclusions";
        return prefix + " completed";
    }
}

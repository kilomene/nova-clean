using NovaClean.Ipc;

namespace NovaClean.Desktop.ViewModels;

/// <summary>
/// Renders a ScanCoverageDto (Phase 3 §3) as plain text for the UI. Every
/// number comes from the service's measured coverage — the UI invents
/// nothing, and an absent coverage report renders as "not reported".
/// </summary>
public static class CoverageText
{
    public static string Full(ScanCoverageDto? c)
    {
        if (c == null) return "Coverage report: not reported by the service for this scan.";
        var lines = new List<string>
        {
            "Final status: " + (c.FinalStatus.Length > 0 ? c.FinalStatus : "—"),
            "Volumes: " + c.VolumesDiscovered + " discovered, " + c.VolumesScanned + " scanned" +
                (c.Resumed ? " · resumed from an interrupted scan" : ""),
            "Directories: " + c.DirectoriesDiscovered + " discovered, " + c.DirectoriesScanned + " scanned, " +
                c.DirectoriesInaccessible + " inaccessible, " + c.DirectoriesSkippedReparse + " reparse points not descended",
            "Files: " + c.FilesDiscovered + " discovered — " + c.FilesFullyAnalyzed + " fully analyzed, " +
                c.FilesPartiallyAnalyzed + " partially analyzed (" + c.FilesUnsupported + " due to unsupported content), " +
                c.FilesInaccessible + " inaccessible, " + c.FilesSkipped + " duplicate(s) skipped, " +
                c.FilesChangedDuringScan + " changed during scan",
            "Alternate data streams: " + c.StreamsDiscovered + " discovered, " + c.StreamsScanned + " scanned, " +
                c.StreamsSuspicious + " suspicious",
            "Threats: " + c.ThreatsDetected + " detected, " + c.ThreatsQuarantined + " quarantined by this scan",
            "Quarantine integrity: " + c.QuarantineItemsIntegrityChecked + " item(s) checked, " +
                c.QuarantineIntegrityFailures + " failed"
        };
        if (c.EnumerationTruncated)
            lines.Add("Enumeration was truncated at the per-scan bound — coverage is partial.");
        if (c.SystemAreas != null)
        {
            var a = c.SystemAreas;
            lines.Add("System areas: " + a.ServicesExamined + " services, " + a.DriversExamined + " drivers, " +
                a.ScheduledTasksExamined + " scheduled tasks, " + a.StartupEntriesExamined + " startup entries examined; " +
                "boot files " + (a.BootFilesPresent ? "present" : "NOT found") + "; EFI " + a.EfiStatus + ".");
            foreach (string f in a.Findings) lines.Add("  Finding: " + f);
            foreach (string f in a.SecurityFindings) lines.Add("  Security: " + f);
        }
        foreach (string e in c.ExclusionsApplied) lines.Add("Exclusion: " + e);
        foreach (string n in c.Notes) lines.Add("Note: " + n);
        return string.Join("\n", lines);
    }

    /// <summary>One-line live summary for the Scan Running screen.</summary>
    public static string Compact(ScanCoverageDto? c)
    {
        if (c == null) return "";
        return "Coverage so far — volumes: " + c.VolumesScanned + "/" + c.VolumesDiscovered +
            " · dirs inaccessible: " + c.DirectoriesInaccessible +
            " · reparse skipped: " + c.DirectoriesSkippedReparse +
            " · streams: " + c.StreamsScanned + "/" + c.StreamsDiscovered +
            " · inaccessible files: " + c.FilesInaccessible +
            " · changed: " + c.FilesChangedDuringScan;
    }
}

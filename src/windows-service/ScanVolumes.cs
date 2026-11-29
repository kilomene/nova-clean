using System.Runtime.InteropServices;
using System.Text;

namespace NovaClean.Service;

/// <summary>One mounted volume as considered by a Full Scan.</summary>
public sealed class VolumeRecord
{
    public string Root = "";
    public string Label = "";
    public string Format = "";
    public string DriveTypeName = "";
    public bool Ready;
    /// <summary>True when this volume's root becomes a scan root.</summary>
    public bool Included;
    /// <summary>Why not included (always set when Included is false and the volume was discovered).</summary>
    public string? SkipReason;
    public long TotalBytes;
    public long FreeBytes;
}

/// <summary>
/// Volume enumeration for Full Scan (Phase 3 §1): every mounted local
/// volume is DISCOVERED and accounted for; which ones are SCANNED follows
/// a stated policy, never an accident of the code:
///  * Fixed and RAM volumes: always scanned, from the root.
///  * Removable volumes: scanned only when the owner enabled the
///    fullScanIncludeRemovable setting (default off); otherwise recorded
///    as skipped-by-policy in the coverage report.
///  * Network, CD-ROM and unknown/no-root volumes: not local disk scans;
///    recorded with their reason.
///  * A volume that is not ready (no media, spun down, disconnected) is
///    discovered but cannot be scanned — recorded, never silently dropped.
///  * Two drive letters backed by the same physical volume (same volume
///    serial — subst/alias) are scanned once; the alias is recorded as a
///    duplicate so the same bytes are never double-counted as coverage.
/// </summary>
public static class ScanVolumes
{
    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool GetVolumeInformation(string rootPathName,
        StringBuilder? volumeNameBuffer, int volumeNameSize,
        out uint volumeSerialNumber, out uint maximumComponentLength,
        out uint fileSystemFlags, StringBuilder? fileSystemNameBuffer, int fileSystemNameSize);

    internal static uint? TryGetVolumeSerial(string root)
    {
        try
        {
            if (GetVolumeInformation(root, null, 0, out uint serial, out _, out _, null, 0))
                return serial;
        }
        catch (Exception) { /* serial unknown — dedupe falls back to root identity */ }
        return null;
    }

    public static List<VolumeRecord> Enumerate(bool includeRemovable)
    {
        var records = new List<VolumeRecord>();
        var seenSerials = new Dictionary<uint, string>();
        DriveInfo[] drives;
        try { drives = DriveInfo.GetDrives(); }
        catch (Exception) { return records; }

        foreach (DriveInfo d in drives)
        {
            var rec = new VolumeRecord
            {
                Root = d.RootDirectory.FullName,
                DriveTypeName = d.DriveType.ToString(),
                Ready = d.IsReady
            };
            if (d.IsReady)
            {
                try { rec.Label = d.VolumeLabel ?? ""; } catch (Exception) { rec.Label = ""; }
                try { rec.Format = d.DriveFormat ?? ""; } catch (Exception) { rec.Format = ""; }
                try { rec.TotalBytes = d.TotalSize; } catch (Exception) { rec.TotalBytes = 0; }
                try { rec.FreeBytes = d.AvailableFreeSpace; } catch (Exception) { rec.FreeBytes = 0; }
            }

            if (!d.IsReady)
            {
                rec.SkipReason = "not-ready (no media or volume offline)";
                records.Add(rec);
                continue;
            }

            switch (d.DriveType)
            {
                case DriveType.Fixed:
                case DriveType.Ram:
                    rec.Included = true;
                    break;
                case DriveType.Removable:
                    if (includeRemovable) rec.Included = true;
                    else rec.SkipReason = "removable volume excluded by policy (fullScanIncludeRemovable is off)";
                    break;
                case DriveType.Network:
                    rec.SkipReason = "network volume — not a local disk scan";
                    break;
                case DriveType.CDRom:
                    rec.SkipReason = "optical media — not included in disk scans";
                    break;
                default:
                    rec.SkipReason = "unsupported volume type (" + d.DriveType + ")";
                    break;
            }

            if (rec.Included)
            {
                uint? serial = TryGetVolumeSerial(rec.Root);
                if (serial.HasValue)
                {
                    if (seenSerials.TryGetValue(serial.Value, out string? firstRoot))
                    {
                        rec.Included = false;
                        rec.SkipReason = "same physical volume as " + firstRoot + " (scanned once, under that root)";
                    }
                    else seenSerials[serial.Value] = rec.Root;
                }
            }
            records.Add(rec);
        }
        return records;
    }
}

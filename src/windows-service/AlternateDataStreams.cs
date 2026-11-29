using System.Runtime.InteropServices;

namespace NovaClean.Service;

/// <summary>One named NTFS alternate data stream on a file.</summary>
public sealed class AlternateStreamInfo
{
    /// <summary>Stream name without colons or the :$DATA suffix, e.g. "secret" or "Zone.Identifier".</summary>
    public string Name = "";
    public long Size;
}

/// <summary>
/// NTFS alternate data stream enumeration (Phase 3 §5), via the Win32
/// FindFirstStreamW/FindNextStreamW APIs. Named streams are a classic
/// hiding place: content attached to a file that normal listings never
/// show. Streams are enumerated for files on NTFS volumes only; on other
/// filesystems the enumeration simply finds nothing. Reading a stream
/// uses the standard "path:stream" syntax, which the engine opens like
/// any other file.
/// </summary>
public static class AlternateDataStreams
{
    private const int MaxStreamsPerFile = 64;

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct WIN32_FIND_STREAM_DATA
    {
        public long StreamSize;
        // cStreamName is WCHAR[MAX_PATH + 36] in the native struct.
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 296)]
        public string StreamName;
    }

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    private static extern IntPtr FindFirstStreamW(string lpFileName, int dwInfoLevel,
        ref WIN32_FIND_STREAM_DATA lpFindStreamData, uint dwFlags);

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindNextStreamW(IntPtr hFindStream, ref WIN32_FIND_STREAM_DATA lpFindStreamData);

    [DllImport("kernel32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool FindClose(IntPtr hFindFile);

    private static readonly IntPtr InvalidHandleValue = new IntPtr(-1);

    /// <summary>True when the file's volume reports NTFS (streams are an NTFS feature here).</summary>
    public static bool IsNtfsVolume(string path)
    {
        try
        {
            string? root = Path.GetPathRoot(Path.GetFullPath(path));
            if (string.IsNullOrEmpty(root)) return false;
            return string.Equals(new DriveInfo(root).DriveFormat, "NTFS", StringComparison.OrdinalIgnoreCase);
        }
        catch (Exception) { return false; }
    }

    /// <summary>
    /// Enumerate the NAMED streams of a file (the unnamed ::$DATA stream —
    /// the file's ordinary content — is not returned). Never throws: any
    /// failure (non-NTFS, access denied, file vanished) yields an empty list.
    /// </summary>
    public static List<AlternateStreamInfo> Enumerate(string path)
    {
        var result = new List<AlternateStreamInfo>();
        if (!OperatingSystem.IsWindows()) return result;
        IntPtr handle = InvalidHandleValue;
        try
        {
            var data = new WIN32_FIND_STREAM_DATA();
            handle = FindFirstStreamW(LongPath.ForApi(path), 0, ref data, 0);
            if (handle == InvalidHandleValue) return result;
            while (true)
            {
                string? name = ParseStreamName(data.StreamName);
                if (name != null)
                {
                    result.Add(new AlternateStreamInfo { Name = name, Size = data.StreamSize });
                    if (result.Count >= MaxStreamsPerFile) break;
                }
                data = new WIN32_FIND_STREAM_DATA();
                if (!FindNextStreamW(handle, ref data)) break;
            }
        }
        catch (Exception) { /* enumeration failure = no streams reported */ }
        finally
        {
            if (handle != InvalidHandleValue) FindClose(handle);
        }
        return result;
    }

    /// <summary>Parse ":name:$DATA" → "name"; "::$DATA" (the default stream) → null.</summary>
    internal static string? ParseStreamName(string? raw)
    {
        if (string.IsNullOrEmpty(raw)) return null;
        string s = raw;
        if (s.StartsWith(":", StringComparison.Ordinal)) s = s.Substring(1);
        int suffix = s.IndexOf(":$DATA", StringComparison.OrdinalIgnoreCase);
        if (suffix >= 0) s = s.Substring(0, suffix);
        if (s.Length == 0 || s == "$DATA") return null;
        return s;
    }

    /// <summary>The full NTFS path of a stream, for the engine: "C:\file.txt:stream".</summary>
    public static string StreamPath(string filePath, string streamName) => filePath + ":" + streamName;

    /// <summary>
    /// True when the stream's first two bytes are the executable "MZ"
    /// header — executable content hidden in a stream. Used only as a
    /// suspicion indicator on non-executable host files, never as a verdict
    /// on its own. Never throws.
    /// </summary>
    public static bool StreamStartsWithMz(string filePath, string streamName)
    {
        try
        {
            using var fs = new FileStream(LongPath.ForApi(StreamPath(filePath, streamName)),
                FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            int b0 = fs.ReadByte();
            int b1 = fs.ReadByte();
            return b0 == 'M' && b1 == 'Z';
        }
        catch (Exception) { return false; }
    }

    /// <summary>Host extensions that legitimately carry executable content.</summary>
    internal static bool HostIsExecutable(string filePath)
    {
        string ext = Path.GetExtension(filePath).ToLowerInvariant();
        return ext == ".exe" || ext == ".dll" || ext == ".sys" || ext == ".scr" ||
               ext == ".com" || ext == ".cpl" || ext == ".ocx" || ext == ".msi";
    }
}

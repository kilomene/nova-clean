using System.Buffers.Binary;
using System.Text;

namespace NovaClean.Service;

/// <summary>
/// Phase 5: a READ-ONLY parser for Windows registry hive files (the "regf"
/// on-disk format used by SOFTWARE, SYSTEM, NTUSER.DAT and friends), built
/// for OFFLINE investigation of a non-running Windows installation.
///
/// HONESTY LABELS:
///   * The hive file is treated as HOSTILE input. It comes from a disk that
///     may be infected, damaged, or deliberately crafted to crash parsers.
///     Every offset, count and length read from the file is bounds-checked
///     against the actual file bytes before it is used; every structural
///     violation raises <see cref="InvalidDataException"/> with a precise
///     message — never an unchecked read, never a hang (cell visits, list
///     recursion, key depth, counts, name and data sizes are all capped).
///   * This parser NEVER writes to the hive file, NEVER loads it into the
///     live registry, and NEVER executes anything it finds. It reads bytes
///     from a file the caller points at, and nothing more.
///   * Scope: the classic cell types only — key nodes ("nk"), value cells
///     ("vk"), subkey lists ("lf"/"lh"/"li"/"ri") and "db" big-data
///     segments. Security cells ("sk"), class names and slack/ deleted-cell
///     recovery are out of scope and are not surfaced.
/// </summary>
public sealed class RegistryHive : IDisposable
{
    // ---- Format constants -------------------------------------------------
    private const int HeaderSize = 4096;          // the regf header block
    private const int RootOffsetField = 0x24;     // uint32 in the header: root cell offset
    private const long MaxFileSize = 512L * 1024 * 1024;

    // ---- Hardening caps (hostile-input bounds) ----------------------------
    private const uint MaxSubkeysPerKey = 100_000;
    private const uint MaxValuesPerKey = 100_000;
    private const int MaxCellsVisited = 1_000_000;   // global anti-cycle / anti-bomb budget
    private const int MaxKeyPathDepth = 64;          // OpenKey path segments
    private const int MaxListDepth = 8;              // "ri" subkey-list nesting
    private const int MaxNameLength = 16 * 1024;     // key / value names
    private const int MaxDataLength = 16 * 1024 * 1024; // a single value's data
    private const int BigDataSegmentSize = 16344;    // 0x3FD8, the "db" segment payload

    private readonly byte[] _data;
    private readonly List<(int Start, int End)> _hbins = new();
    private readonly uint _rootCellOffset;
    private int _cellsVisited;
    private bool _disposed;

    private RegistryHive(byte[] data)
    {
        _data = data;
        if (data.Length < HeaderSize + 32)
            throw new InvalidDataException(
                $"Hive file is {data.Length} bytes; a valid hive needs at least the {HeaderSize}-byte header plus one hbin block.");
        if (data[0] != (byte)'r' || data[1] != (byte)'e' || data[2] != (byte)'g' || data[3] != (byte)'f')
            throw new InvalidDataException("Hive file does not start with the \"regf\" signature.");

        ParseHbins();

        _rootCellOffset = ReadU32(RootOffsetField);
        if (_rootCellOffset == 0xFFFFFFFF)
            throw new InvalidDataException("Hive header root cell offset is 0xFFFFFFFF (unset).");
        // Validate the root cell eagerly so a bad root fails at Open, not mid-walk.
        _ = ParseNk(_rootCellOffset);
    }

    /// <summary>
    /// Opens a hive file read-only. The whole file is read into memory
    /// (files over 512 MB are rejected). Malformed CONTENT always surfaces
    /// as <see cref="InvalidDataException"/>; genuine I/O failures (missing
    /// file, unreadable media) surface as their normal I/O exceptions.
    /// </summary>
    public static RegistryHive Open(string path)
    {
        ArgumentNullException.ThrowIfNull(path);
        var info = new FileInfo(path);
        if (info.Exists && info.Length > MaxFileSize)
            throw new InvalidDataException(
                $"Hive file is {info.Length} bytes, over the {MaxFileSize}-byte safety cap; refusing to load it.");
        byte[] data = File.ReadAllBytes(path);
        if (data.Length > MaxFileSize)
            throw new InvalidDataException(
                $"Hive file is {data.Length} bytes, over the {MaxFileSize}-byte safety cap; refusing to parse it.");
        return new RegistryHive(data);
    }

    public void Dispose() => _disposed = true;

    // ---- Navigation ---------------------------------------------------------

    /// <summary>The hive's root key.</summary>
    public HiveKey RootKey
    {
        get
        {
            ThrowIfDisposed();
            NkCell root = ParseNk(_rootCellOffset);
            return new HiveKey(this, _rootCellOffset, root.Name);
        }
    }

    /// <summary>
    /// Opens a key by '\'-separated path relative to the hive root,
    /// case-insensitive (e.g. "Microsoft\Windows\CurrentVersion\Run").
    /// Returns null when any path segment does not exist. An empty path
    /// returns the root key.
    /// </summary>
    public HiveKey? OpenKey(string path)
    {
        ThrowIfDisposed();
        ArgumentNullException.ThrowIfNull(path);
        HiveKey current = RootKey;
        if (path.Length == 0) return current;
        string[] parts = path.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length > MaxKeyPathDepth)
            throw new InvalidDataException(
                $"Key path has {parts.Length} segments, over the {MaxKeyPathDepth}-segment safety cap.");
        foreach (string part in parts)
        {
            HiveKey? next = current.OpenSubKey(part);
            if (next == null) return null;
            current = next;
        }
        return current;
    }

    // ---- Cell plumbing (all bounds-checked) ---------------------------------

    private void ParseHbins()
    {
        long pos = HeaderSize;
        while (pos < _data.Length)
        {
            if (pos + 32 > _data.Length)
                throw new InvalidDataException($"Truncated hbin header at file offset {pos}.");
            if (!SignatureAt((int)pos, "hbin"))
                throw new InvalidDataException($"Expected an \"hbin\" block at file offset {pos}.");
            uint size = ReadU32((int)pos + 8);
            if (size < 32)
                throw new InvalidDataException($"hbin block at file offset {pos} declares an invalid size of {size}.");
            if (pos + size > _data.Length)
                throw new InvalidDataException(
                    $"hbin block at file offset {pos} declares size {size}, which runs past the end of the {_data.Length}-byte file.");
            _hbins.Add(((int)pos, (int)(pos + size)));
            pos += size;
        }
        if (_hbins.Count == 0)
            throw new InvalidDataException("Hive file contains no hbin blocks.");
    }

    /// <summary>
    /// Resolves a cell offset (relative to the first hbin) to the file
    /// offset of its payload (just past the signed size field) and the
    /// payload length. Validates that the cell lives inside an hbin and
    /// that its declared size fits inside that hbin.
    /// </summary>
    private int CellPayload(uint cellOffset, out int payloadLength)
    {
        if (++_cellsVisited > MaxCellsVisited)
            throw new InvalidDataException(
                $"Cell visit budget of {MaxCellsVisited} exceeded; the hive is cyclic or absurdly large.");

        long fileOffset = HeaderSize + (long)cellOffset;
        int hbinEnd = -1;
        foreach ((int start, int end) in _hbins)
        {
            if (fileOffset >= start && fileOffset < end) { hbinEnd = end; break; }
        }
        if (hbinEnd < 0)
            throw new InvalidDataException($"Cell offset 0x{cellOffset:X} does not point inside any hbin block.");
        if (fileOffset + 4 > hbinEnd)
            throw new InvalidDataException($"Cell at offset 0x{cellOffset:X} has no room for its size field inside its hbin.");

        int size = ReadI32((int)fileOffset);
        if (size == 0 || size == int.MinValue)
            throw new InvalidDataException($"Cell at offset 0x{cellOffset:X} declares an invalid size of {size}.");
        long cellSize = size < 0 ? -(long)size : size;   // negative size = allocated cell
        if (cellSize < 4)
            throw new InvalidDataException($"Cell at offset 0x{cellOffset:X} declares a size of {cellSize}, smaller than its own size field.");
        if (fileOffset + cellSize > hbinEnd)
            throw new InvalidDataException(
                $"Cell at offset 0x{cellOffset:X} declares size {cellSize}, which runs past the end of its hbin block.");

        payloadLength = (int)(cellSize - 4);
        return (int)(fileOffset + 4);
    }

    // ---- nk / vk / list parsing ----------------------------------------------

    internal readonly struct NkCell
    {
        public readonly string Name;
        public readonly uint SubkeyCount;
        public readonly uint SubkeyListOffset;
        public readonly uint ValueCount;
        public readonly uint ValueListOffset;

        public NkCell(string name, uint subkeyCount, uint subkeyListOffset, uint valueCount, uint valueListOffset)
        {
            Name = name;
            SubkeyCount = subkeyCount;
            SubkeyListOffset = subkeyListOffset;
            ValueCount = valueCount;
            ValueListOffset = valueListOffset;
        }
    }

    internal NkCell ParseNk(uint cellOffset)
    {
        ThrowIfDisposed();
        int p = CellPayload(cellOffset, out int len);
        if (len < 0x4C)
            throw new InvalidDataException($"Key node at offset 0x{cellOffset:X} is {len} bytes; an nk cell needs at least 0x4C.");
        if (!SignatureAt(p, "nk"))
            throw new InvalidDataException($"Cell at offset 0x{cellOffset:X} does not start with the \"nk\" signature.");

        // The flags word sits at nk+0x02; bit 0x20 (KEY_COMP_NAME) means the
        // key name is stored compressed as single-byte (Latin-1) characters
        // instead of UTF-16LE. (Some write-ups misplace this flag; 0x02 is
        // where every real hive and the regfi/chntpw parsers read it.)
        ushort flags = ReadU16(p + 0x02);
        // Field layout verified byte-by-byte against real `reg save`
        // hives (the Phase 5 gate fixtures): subkey count/list at
        // 0x14/0x1C, value count/list at 0x24/0x28. The volatile twins
        // (0x10, 0x18, 0x20) describe the in-memory state at last mount —
        // real hives carry 0xFFFFFFFF there — and 0x2C is the security
        // cell offset; neither is trustworthy on a dead disk. An earlier
        // revision read the value fields at 0x28/0x2C, which made every
        // real hive's root key "claim 4294967295 values" and rendered
        // offline collection blind; the synthetic test writer shared the
        // wrong offsets, so the unit tests could not see it. The gate's
        // real-hive fixtures caught it.
        uint subkeyCount = ReadU32(p + 0x14);
        uint subkeyListOffset = ReadU32(p + 0x1C);
        uint valueCount = ReadU32(p + 0x24);
        uint valueListOffset = ReadU32(p + 0x28);
        if (subkeyCount > MaxSubkeysPerKey)
            throw new InvalidDataException($"Key at offset 0x{cellOffset:X} claims {subkeyCount} subkeys, over the {MaxSubkeysPerKey} cap.");
        if (valueCount > MaxValuesPerKey)
            throw new InvalidDataException($"Key at offset 0x{cellOffset:X} claims {valueCount} values, over the {MaxValuesPerKey} cap.");

        ushort nameLength = ReadU16(p + 0x48);
        if (nameLength > MaxNameLength)
            throw new InvalidDataException($"Key at offset 0x{cellOffset:X} claims a {nameLength}-byte name, over the {MaxNameLength}-byte cap.");
        if (0x4C + nameLength > len)
            throw new InvalidDataException($"Key name at offset 0x{cellOffset:X} runs past the end of its cell.");
        bool compressed = (flags & 0x20) != 0;
        string name = DecodeName(p + 0x4C, nameLength, compressed, $"key at offset 0x{cellOffset:X}");
        return new NkCell(name, subkeyCount, subkeyListOffset, valueCount, valueListOffset);
    }

    internal List<uint> GetSubkeyOffsets(uint keyCellOffset)
    {
        NkCell nk = ParseNk(keyCellOffset);
        var offsets = new List<uint>();
        if (nk.SubkeyCount == 0) return offsets;
        ParseSubkeyList(nk.SubkeyListOffset, depth: 0, offsets);
        if (offsets.Count != nk.SubkeyCount)
            throw new InvalidDataException(
                $"Key at offset 0x{keyCellOffset:X} claims {nk.SubkeyCount} subkeys but its list yields {offsets.Count}.");
        return offsets;
    }

    private void ParseSubkeyList(uint listOffset, int depth, List<uint> results)
    {
        if (depth > MaxListDepth)
            throw new InvalidDataException(
                $"Subkey list nesting exceeds {MaxListDepth} levels at offset 0x{listOffset:X}; the list is cyclic or corrupt.");
        int p = CellPayload(listOffset, out int len);
        if (len < 4)
            throw new InvalidDataException($"Subkey list at offset 0x{listOffset:X} is {len} bytes; too small for its header.");
        string signature = TwoCharsAt(p);
        ushort count = ReadU16(p + 2);

        switch (signature)
        {
            case "lf":
            case "lh":
                // Entries: uint32 offset + 2-byte name hint + 2 padding bytes.
                if (4L + (long)count * 8 > len)
                    throw new InvalidDataException($"Subkey list at offset 0x{listOffset:X} claims {count} entries that do not fit in its cell.");
                for (int i = 0; i < count; i++)
                    results.Add(ReadU32(p + 4 + i * 8));
                break;
            case "li":
                if (4L + (long)count * 4 > len)
                    throw new InvalidDataException($"Subkey list at offset 0x{listOffset:X} claims {count} entries that do not fit in its cell.");
                for (int i = 0; i < count; i++)
                    results.Add(ReadU32(p + 4 + i * 4));
                break;
            case "ri":
                // Index of further subkey lists — recurse, depth-capped.
                if (4L + (long)count * 4 > len)
                    throw new InvalidDataException($"Subkey index at offset 0x{listOffset:X} claims {count} entries that do not fit in its cell.");
                for (int i = 0; i < count; i++)
                    ParseSubkeyList(ReadU32(p + 4 + i * 4), depth + 1, results);
                break;
            default:
                throw new InvalidDataException($"Unknown subkey list signature \"{signature}\" at offset 0x{listOffset:X}.");
        }
        if (results.Count > MaxSubkeysPerKey)
            throw new InvalidDataException($"Subkey enumeration exceeded the {MaxSubkeysPerKey} cap.");
    }

    internal List<(string Name, HiveValue Value)> ReadValues(uint keyCellOffset)
    {
        NkCell nk = ParseNk(keyCellOffset);
        var values = new List<(string, HiveValue)>();
        if (nk.ValueCount == 0) return values;
        int p = CellPayload(nk.ValueListOffset, out int len);
        if ((long)nk.ValueCount * 4 > len)
            throw new InvalidDataException(
                $"Value list for key at offset 0x{keyCellOffset:X} claims {nk.ValueCount} values that do not fit in its cell.");
        for (int i = 0; i < nk.ValueCount; i++)
        {
            uint valueOffset = ReadU32(p + i * 4);
            values.Add(ParseVk(valueOffset));
        }
        return values;
    }

    private (string Name, HiveValue Value) ParseVk(uint cellOffset)
    {
        int p = CellPayload(cellOffset, out int len);
        if (len < 0x14)
            throw new InvalidDataException($"Value cell at offset 0x{cellOffset:X} is {len} bytes; a vk cell needs at least 0x14.");
        if (!SignatureAt(p, "vk"))
            throw new InvalidDataException($"Cell at offset 0x{cellOffset:X} does not start with the \"vk\" signature.");

        ushort nameLength = ReadU16(p + 0x02);
        uint dataLengthRaw = ReadU32(p + 0x04);
        uint dataOffset = ReadU32(p + 0x08);
        uint type = ReadU32(p + 0x0C);
        ushort flags = ReadU16(p + 0x10);

        string name = "";
        if (nameLength > 0)
        {
            if (nameLength > MaxNameLength)
                throw new InvalidDataException($"Value at offset 0x{cellOffset:X} claims a {nameLength}-byte name, over the {MaxNameLength}-byte cap.");
            if (0x14 + nameLength > len)
                throw new InvalidDataException($"Value name at offset 0x{cellOffset:X} runs past the end of its cell.");
            bool ascii = (flags & 0x01) != 0;   // vk flag bit 0: name is single-byte
            name = DecodeName(p + 0x14, nameLength, ascii, $"value at offset 0x{cellOffset:X}");
        }

        bool inline = (dataLengthRaw & 0x80000000) != 0;
        uint dataLength = dataLengthRaw & 0x7FFFFFFF;
        if (dataLength > MaxDataLength)
            throw new InvalidDataException($"Value at offset 0x{cellOffset:X} claims {dataLength} bytes of data, over the {MaxDataLength}-byte cap.");

        byte[] data;
        if (inline)
        {
            // Data of up to 4 bytes is stored in the data-offset field itself.
            if (dataLength > 4)
                throw new InvalidDataException($"Value at offset 0x{cellOffset:X} claims {dataLength} bytes of inline data; at most 4 fit.");
            data = new byte[dataLength];
            Array.Copy(_data, p + 0x08, data, 0, (int)dataLength);
        }
        else if (dataLength == 0)
        {
            data = Array.Empty<byte>();
        }
        else
        {
            int dp = CellPayload(dataOffset, out int dlen);
            if (dataLength > BigDataSegmentSize && dlen >= 2 && _data[dp] == (byte)'d' && _data[dp + 1] == (byte)'b')
            {
                data = ReadBigData(dp, dlen, (int)dataLength, cellOffset);
            }
            else
            {
                if (dlen < dataLength)
                    throw new InvalidDataException(
                        $"Value data at offset 0x{dataOffset:X} is {dlen} bytes but the value claims {dataLength}.");
                data = new byte[dataLength];
                Array.Copy(_data, dp, data, 0, (int)dataLength);
            }
        }
        return (name, new HiveValue(type, data));
    }

    /// <summary>
    /// Reads a "db" big-data cell: a header (segment count + offset of a
    /// list of segment cell offsets) followed by segment cells each
    /// carrying up to <see cref="BigDataSegmentSize"/> bytes.
    /// </summary>
    private byte[] ReadBigData(int dbPayload, int dbLength, int dataLength, uint valueCellOffset)
    {
        if (dbLength < 8)
            throw new InvalidDataException($"Big-data cell for value at offset 0x{valueCellOffset:X} is {dbLength} bytes; too small for its header.");
        ushort segmentCount = ReadU16(dbPayload + 2);
        uint listOffset = ReadU32(dbPayload + 4);
        long expectedSegments = (dataLength + (long)BigDataSegmentSize - 1) / BigDataSegmentSize;
        if (segmentCount != expectedSegments)
            throw new InvalidDataException(
                $"Big-data cell for value at offset 0x{valueCellOffset:X} claims {segmentCount} segments for {dataLength} bytes; {expectedSegments} expected.");
        int lp = CellPayload(listOffset, out int llen);
        if ((long)segmentCount * 4 > llen)
            throw new InvalidDataException($"Big-data segment list for value at offset 0x{valueCellOffset:X} does not fit in its cell.");

        var data = new byte[dataLength];
        int written = 0;
        for (int i = 0; i < segmentCount; i++)
        {
            uint segmentOffset = ReadU32(lp + i * 4);
            int sp = CellPayload(segmentOffset, out int slen);
            int take = Math.Min(BigDataSegmentSize, dataLength - written);
            if (slen < take)
                throw new InvalidDataException(
                    $"Big-data segment {i} for value at offset 0x{valueCellOffset:X} is {slen} bytes; {take} needed.");
            Array.Copy(_data, sp, data, written, take);
            written += take;
        }
        return data;
    }

    // ---- Primitive reads (callers have already bounds-checked the range) ----

    private string DecodeName(int offset, int length, bool singleByte, string owner)
    {
        if (singleByte)
            return Encoding.Latin1.GetString(_data, offset, length);
        if ((length & 1) != 0)
            throw new InvalidDataException($"UTF-16 name of the {owner} has an odd byte length of {length}.");
        return Encoding.Unicode.GetString(_data, offset, length);
    }

    private bool SignatureAt(int offset, string signature) =>
        _data[offset] == (byte)signature[0] && _data[offset + 1] == (byte)signature[1] &&
        (signature.Length < 3 || _data[offset + 2] == (byte)signature[2]) &&
        (signature.Length < 4 || _data[offset + 3] == (byte)signature[3]);

    private string TwoCharsAt(int offset) => new(new[] { (char)_data[offset], (char)_data[offset + 1] });

    private ushort ReadU16(int offset) => BinaryPrimitives.ReadUInt16LittleEndian(_data.AsSpan(offset, 2));
    private uint ReadU32(int offset) => BinaryPrimitives.ReadUInt32LittleEndian(_data.AsSpan(offset, 4));
    private int ReadI32(int offset) => BinaryPrimitives.ReadInt32LittleEndian(_data.AsSpan(offset, 4));

    internal void ThrowIfDisposed()
    {
        if (_disposed) throw new ObjectDisposedException(nameof(RegistryHive));
    }
}

/// <summary>
/// One key in an offline hive. A lightweight handle: the underlying hive
/// must stay alive (not disposed) while the key is used. All enumeration
/// re-reads and re-validates the on-disk structures on every call.
/// </summary>
public sealed class HiveKey
{
    private readonly RegistryHive _hive;
    private readonly uint _cellOffset;

    internal HiveKey(RegistryHive hive, uint cellOffset, string name)
    {
        _hive = hive;
        _cellOffset = cellOffset;
        Name = name;
    }

    /// <summary>The key's own name (the last path segment; the root key's stored name for the root).</summary>
    public string Name { get; }

    /// <summary>Names of all immediate subkeys, in on-disk list order.</summary>
    public IReadOnlyList<string> GetSubKeyNames()
    {
        var names = new List<string>();
        foreach (uint offset in _hive.GetSubkeyOffsets(_cellOffset))
            names.Add(_hive.ParseNk(offset).Name);
        return names;
    }

    /// <summary>Names of all values on this key; the default value is reported as "".</summary>
    public IReadOnlyList<string> GetValueNames()
    {
        var names = new List<string>();
        foreach ((string name, _) in _hive.ReadValues(_cellOffset))
            names.Add(name);
        return names;
    }

    /// <summary>Opens an immediate subkey by name (case-insensitive); null when absent.</summary>
    public HiveKey? OpenSubKey(string name)
    {
        ArgumentNullException.ThrowIfNull(name);
        foreach (uint offset in _hive.GetSubkeyOffsets(_cellOffset))
        {
            RegistryHive.NkCell nk = _hive.ParseNk(offset);
            if (string.Equals(nk.Name, name, StringComparison.OrdinalIgnoreCase))
                return new HiveKey(_hive, offset, nk.Name);
        }
        return null;
    }

    /// <summary>
    /// Gets a value by name (case-insensitive); null when absent.
    /// A null or empty name addresses the key's default value.
    /// </summary>
    public HiveValue? GetValue(string? name)
    {
        string wanted = name ?? "";
        foreach ((string valueName, HiveValue value) in _hive.ReadValues(_cellOffset))
        {
            if (string.Equals(valueName, wanted, StringComparison.OrdinalIgnoreCase))
                return value;
        }
        return null;
    }
}

/// <summary>
/// One registry value read from an offline hive: its raw type code and raw
/// data bytes, plus typed views for the common encodings. The typed views
/// return null when the value's type does not match the view — they never
/// guess at an encoding the type code does not promise.
/// </summary>
public sealed class HiveValue
{
    // Registry value type codes (winnt.h).
    public const uint RegSz = 1;
    public const uint RegExpandSz = 2;
    public const uint RegBinary = 3;
    public const uint RegDword = 4;
    public const uint RegMultiSz = 7;

    internal HiveValue(uint type, byte[] data)
    {
        Type = type;
        Data = data;
    }

    /// <summary>The raw REG_* type code.</summary>
    public uint Type { get; }

    /// <summary>The raw data bytes, exactly as stored (defensive copy made by the parser).</summary>
    public byte[] Data { get; }

    /// <summary>For REG_SZ / REG_EXPAND_SZ: the UTF-16LE string with trailing NULs trimmed. Otherwise null.</summary>
    public string? AsString()
    {
        if (Type != RegSz && Type != RegExpandSz) return null;
        int length = Data.Length & ~1;   // drop a dangling half-character, if any
        if (length == 0) return "";
        return Encoding.Unicode.GetString(Data, 0, length).TrimEnd('\0');
    }

    /// <summary>For REG_DWORD: the little-endian 32-bit value. Otherwise null.</summary>
    public uint? AsDword()
    {
        if (Type != RegDword || Data.Length < 4) return null;
        return BinaryPrimitives.ReadUInt32LittleEndian(Data);
    }

    /// <summary>For REG_MULTI_SZ: the sequence of UTF-16LE strings. Otherwise null.</summary>
    public string[]? AsMultiString()
    {
        if (Type != RegMultiSz) return null;
        int length = Data.Length & ~1;
        if (length == 0) return Array.Empty<string>();
        string all = Encoding.Unicode.GetString(Data, 0, length);
        string[] parts = all.Split('\0');
        int count = parts.Length;
        while (count > 0 && parts[count - 1].Length == 0) count--;   // trailing terminators
        if (count == parts.Length) return parts;
        var trimmed = new string[count];
        Array.Copy(parts, trimmed, count);
        return trimmed;
    }
}

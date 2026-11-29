using System.Buffers.Binary;
using System.Text;
using Xunit;

namespace NovaClean.Service.Tests;

/// <summary>
/// Phase 5 proofs: the offline registry-hive parser (hostile-input
/// handling included), the persistence classification matrix, target-path
/// extraction, and a full OfflinePersistence.Collect over a fixture
/// Windows installation. The hives are produced by a minimal writer in
/// this file that emits real regf bytes — the parser is tested against
/// the format, not against a mock of itself.
/// </summary>
public sealed class Phase5HiveTests
{
    // =====================================================================
    // Minimal hive writer (test fixture infrastructure)
    // =====================================================================

    private sealed class HKey
    {
        public string Name = "";
        public List<HKey> SubKeys = new();
        public List<HVal> Values = new();
        internal int NkOffset;
        internal int SubkeyListOffset = -1;
        internal int ValueListOffset = -1;
    }

    private sealed class HVal
    {
        public string Name = "";
        public uint Type;
        public byte[] Data = Array.Empty<byte>();
        public bool Inline;
        internal int VkOffset;
        internal int DataOffset = -1;
    }

    private static HVal Sz(string name, string value) =>
        new() { Name = name, Type = HiveValue.RegSz, Data = Encoding.Unicode.GetBytes(value + "\0") };

    private static HVal ExpandSz(string name, string value) =>
        new() { Name = name, Type = HiveValue.RegExpandSz, Data = Encoding.Unicode.GetBytes(value + "\0") };

    private static HVal Dword(string name, uint value)
    {
        var data = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(data, value);
        return new HVal { Name = name, Type = HiveValue.RegDword, Data = data, Inline = true };
    }

    private static HVal MultiSz(string name, params string[] values) =>
        new() { Name = name, Type = HiveValue.RegMultiSz, Data = Encoding.Unicode.GetBytes(string.Join("\0", values) + "\0\0") };

    private static HKey Key(string name, params HKey[] subKeys)
    {
        var key = new HKey { Name = name };
        key.SubKeys.AddRange(subKeys);
        return key;
    }

    private static int Align8(int n) => (n + 7) & ~7;

    /// <summary>
    /// Builds a valid single-hbin regf file from a key tree: 4096-byte
    /// header (root offset at 0x24), one hbin, nk/vk/lf cells and value
    /// lists, all offsets relative to the first hbin exactly as the real
    /// format lays them out. Key names are stored compressed (ASCII,
    /// nk flag 0x20); value names are stored UTF-16LE (vk flag bit 0 clear).
    /// </summary>
    private static byte[] BuildHive(HKey root)
    {
        int next = 32;   // first cell sits right after the 32-byte hbin header
        int Alloc(int payloadLength)
        {
            int offset = next;
            next += Align8(4 + payloadLength);
            return offset;
        }

        void Layout(HKey key)
        {
            key.NkOffset = Alloc(0x4C + Encoding.ASCII.GetByteCount(key.Name));
            if (key.Values.Count > 0)
            {
                key.ValueListOffset = Alloc(4 * key.Values.Count);
                foreach (HVal value in key.Values)
                {
                    value.VkOffset = Alloc(0x14 + Encoding.Unicode.GetByteCount(value.Name));
                    if (!value.Inline) value.DataOffset = Alloc(value.Data.Length);
                }
            }
            if (key.SubKeys.Count > 0)
            {
                key.SubkeyListOffset = Alloc(4 + 8 * key.SubKeys.Count);
                foreach (HKey sub in key.SubKeys) Layout(sub);
            }
        }
        Layout(root);

        int hbinSize = Align8(next + 4095) & ~4095;
        if (hbinSize < 4096) hbinSize = 4096;
        var buf = new byte[4096 + hbinSize];

        void W16(int offset, ushort v) => BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(offset), v);
        void W32(int offset, uint v) => BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(offset), v);
        void WI32(int offset, int v) => BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(offset), v);
        void Put(int offset, string s) => Encoding.ASCII.GetBytes(s).CopyTo(buf, offset);
        void PutBytes(int offset, byte[] bytes) => bytes.CopyTo(buf, offset);

        // Header.
        Put(0, "regf");
        W32(0x24, (uint)root.NkOffset);
        // hbin header.
        Put(4096, "hbin");
        W32(4096 + 4, 0);
        W32(4096 + 8, (uint)hbinSize);

        void WriteValue(HVal value)
        {
            byte[] nameBytes = Encoding.Unicode.GetBytes(value.Name);
            int cell = 4096 + value.VkOffset;
            WI32(cell, -Align8(4 + 0x14 + nameBytes.Length));
            int p = cell + 4;
            Put(p, "vk");
            W16(p + 0x02, (ushort)nameBytes.Length);
            if (value.Inline)
            {
                W32(p + 0x04, 0x80000000u | (uint)value.Data.Length);
                PutBytes(p + 0x08, value.Data);   // inline data lives in the offset field
            }
            else
            {
                W32(p + 0x04, (uint)value.Data.Length);
                W32(p + 0x08, (uint)value.DataOffset);
            }
            W32(p + 0x0C, value.Type);
            W16(p + 0x10, 0);   // value name is UTF-16LE
            PutBytes(p + 0x14, nameBytes);
            if (!value.Inline && value.Data.Length > 0)
            {
                int dataCell = 4096 + value.DataOffset;
                WI32(dataCell, -Align8(4 + value.Data.Length));
                PutBytes(dataCell + 4, value.Data);
            }
        }

        void WriteKey(HKey key)
        {
            byte[] nameBytes = Encoding.ASCII.GetBytes(key.Name);
            int cell = 4096 + key.NkOffset;
            WI32(cell, -Align8(4 + 0x4C + nameBytes.Length));
            int p = cell + 4;
            Put(p, "nk");
            W16(p + 0x02, 0x20);   // KEY_COMP_NAME: name stored compressed/ASCII
            W32(p + 0x14, (uint)key.SubKeys.Count);
            W32(p + 0x1C, (uint)(key.SubkeyListOffset < 0 ? 0 : key.SubkeyListOffset));
            // Value count/list at 0x24/0x28 — the REAL regf layout,
            // verified against `reg save` hives. (This writer previously
            // wrote them at 0x28/0x2C, matching a parser bug; the pair of
            // them hid the bug from every synthetic test until the
            // release gate's real-hive fixtures exposed it.)
            W32(p + 0x24, (uint)key.Values.Count);
            W32(p + 0x28, (uint)(key.ValueListOffset < 0 ? 0 : key.ValueListOffset));
            W16(p + 0x48, (ushort)nameBytes.Length);
            PutBytes(p + 0x4C, nameBytes);

            if (key.Values.Count > 0)
            {
                int list = 4096 + key.ValueListOffset;
                WI32(list, -Align8(4 + 4 * key.Values.Count));
                for (int i = 0; i < key.Values.Count; i++)
                    W32(list + 4 + i * 4, (uint)key.Values[i].VkOffset);
                foreach (HVal value in key.Values) WriteValue(value);
            }
            if (key.SubKeys.Count > 0)
            {
                int list = 4096 + key.SubkeyListOffset;
                WI32(list, -Align8(4 + 4 + 8 * key.SubKeys.Count));
                int lp = list + 4;
                Put(lp, "lf");
                W16(lp + 2, (ushort)key.SubKeys.Count);
                for (int i = 0; i < key.SubKeys.Count; i++)
                {
                    W32(lp + 4 + i * 8, (uint)key.SubKeys[i].NkOffset);
                    W16(lp + 4 + i * 8 + 4, (ushort)(key.SubKeys[i].Name.Length > 0 ? key.SubKeys[i].Name[0] : 0));
                }
                foreach (HKey sub in key.SubKeys) WriteKey(sub);
            }
        }
        WriteKey(root);
        return buf;
    }

    /// <summary>The standard parser-test hive: ROOT\Microsoft\Windows\CurrentVersion\{Run, RunOnce}.</summary>
    private static byte[] BuildParserHive()
    {
        var run = Key("Run");
        run.Values.Add(Sz("Evil", "\"C:\\Temp\\evil.exe\" /silent"));
        run.Values.Add(MultiSz("Multi", "one", "two"));
        run.Values.Add(Sz("", "default-data"));

        var currentVersion = Key("CurrentVersion", run, Key("RunOnce"));
        currentVersion.Values.Add(Dword("InlineDword", 7));

        return BuildHive(Key("ROOT", Key("Microsoft", Key("Windows", currentVersion))));
    }

    private static string WriteTempHive(TempDir dir, byte[] bytes, string name = "SOFTWARE")
    {
        string path = dir.Combine(name);
        File.WriteAllBytes(path, bytes);
        return path;
    }

    // =====================================================================
    // Parser: valid hives
    // =====================================================================

    [Fact]
    public void Parser_ReadsBackKeysAndValuesExactly()
    {
        using var dir = new TempDir();
        string path = WriteTempHive(dir, BuildParserHive());
        using var hive = RegistryHive.Open(path);

        HiveKey? run = hive.OpenKey(@"Microsoft\Windows\CurrentVersion\Run");
        Assert.NotNull(run);
        Assert.Equal("Run", run!.Name);

        // Case-insensitive navigation across the whole path.
        Assert.NotNull(hive.OpenKey(@"microsoft\WINDOWS\currentversion\run"));

        HiveValue? evil = run.GetValue("Evil");
        Assert.NotNull(evil);
        Assert.Equal(HiveValue.RegSz, evil!.Type);
        Assert.Equal("\"C:\\Temp\\evil.exe\" /silent", evil.AsString());
        Assert.Equal("\"C:\\Temp\\evil.exe\" /silent", run.GetValue("evil")!.AsString());
        Assert.Null(evil.AsDword());

        HiveValue? multi = run.GetValue("Multi");
        Assert.NotNull(multi);
        Assert.Equal(HiveValue.RegMultiSz, multi!.Type);
        Assert.Equal(new[] { "one", "two" }, multi.AsMultiString());

        // The default value is addressed by "" and by null alike.
        Assert.Equal("default-data", run.GetValue("")!.AsString());
        Assert.Equal("default-data", run.GetValue(null)!.AsString());

        Assert.Contains("Evil", run.GetValueNames());
        Assert.Contains("Multi", run.GetValueNames());
        Assert.Contains("", run.GetValueNames());
        Assert.Null(run.GetValue("NoSuchValue"));
    }

    [Fact]
    public void Parser_ReadsInlineDwordAndEnumeratesSubkeys()
    {
        using var dir = new TempDir();
        string path = WriteTempHive(dir, BuildParserHive());
        using var hive = RegistryHive.Open(path);

        HiveKey? currentVersion = hive.OpenKey(@"Microsoft\Windows\CurrentVersion");
        Assert.NotNull(currentVersion);

        HiveValue? dword = currentVersion!.GetValue("InlineDword");
        Assert.NotNull(dword);
        Assert.Equal(HiveValue.RegDword, dword!.Type);
        Assert.Equal(4, dword.Data.Length);          // inline data, exactly 4 bytes
        Assert.Equal<uint?>(7u, dword.AsDword());
        Assert.Null(dword.AsString());

        IReadOnlyList<string> subkeys = currentVersion.GetSubKeyNames();
        Assert.Contains("Run", subkeys);
        Assert.Contains("RunOnce", subkeys);
        Assert.Equal(2, subkeys.Count);

        Assert.Null(hive.OpenKey(@"Microsoft\Windows\CurrentVersion\NoSuchKey"));
        Assert.Null(hive.OpenKey(@"NoSuchRoot"));
        Assert.NotNull(hive.OpenKey(""));            // empty path = the root key
        Assert.Equal("ROOT", hive.RootKey.Name);
    }

    // =====================================================================
    // Parser: malformed inputs — InvalidDataException, never a hang
    // =====================================================================

    [Fact]
    public void Parser_RejectsEmptyAndBadMagicFiles()
    {
        using var dir = new TempDir();
        string empty = WriteTempHive(dir, Array.Empty<byte>(), "empty");
        Assert.Throws<InvalidDataException>(() => RegistryHive.Open(empty));

        var junk = new byte[8192];
        Encoding.ASCII.GetBytes("XXXX").CopyTo(junk, 0);
        string badMagic = WriteTempHive(dir, junk, "badmagic");
        Assert.Throws<InvalidDataException>(() => RegistryHive.Open(badMagic));
    }

    [Fact]
    public void Parser_RejectsTruncatedHive()
    {
        using var dir = new TempDir();
        byte[] valid = BuildParserHive();
        byte[] truncated = valid.AsSpan(0, valid.Length / 2).ToArray();   // cut mid-cell
        string path = WriteTempHive(dir, truncated, "truncated");
        Assert.Throws<InvalidDataException>(() => RegistryHive.Open(path));
    }

    [Fact]
    public void Parser_RejectsRootOffsetPastEndOfFile()
    {
        using var dir = new TempDir();
        byte[] bytes = BuildParserHive();
        BinaryPrimitives.WriteUInt32LittleEndian(bytes.AsSpan(0x24), 0x00F00000);
        string path = WriteTempHive(dir, bytes, "badroot");
        Assert.Throws<InvalidDataException>(() => RegistryHive.Open(path));
    }

    [Fact]
    public void Parser_RejectsCyclicSubkeyList()
    {
        using var dir = new TempDir();
        // Hand-built hive whose root key's subkey list is an "ri" cell whose
        // only entry points at itself: naive parsers loop forever here.
        var buf = new byte[4096 + 4096];
        Encoding.ASCII.GetBytes("regf").CopyTo(buf, 0);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(0x24), 32);
        Encoding.ASCII.GetBytes("hbin").CopyTo(buf, 4096);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(4096 + 8), 4096);

        int nkPayloadLength = 0x4C + 4;   // "ROOT"
        int riRelative = 32 + Align8(4 + nkPayloadLength);
        int nkCell = 4096 + 32;
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(nkCell), -(4 + nkPayloadLength));
        int p = nkCell + 4;
        Encoding.ASCII.GetBytes("nk").CopyTo(buf, p);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(p + 0x02), 0x20);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(p + 0x14), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(p + 0x1C), (uint)riRelative);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(p + 0x48), 4);
        Encoding.ASCII.GetBytes("ROOT").CopyTo(buf, p + 0x4C);

        int riCell = 4096 + riRelative;
        BinaryPrimitives.WriteInt32LittleEndian(buf.AsSpan(riCell), -(4 + 8));
        int rp = riCell + 4;
        Encoding.ASCII.GetBytes("ri").CopyTo(buf, rp);
        BinaryPrimitives.WriteUInt16LittleEndian(buf.AsSpan(rp + 2), 1);
        BinaryPrimitives.WriteUInt32LittleEndian(buf.AsSpan(rp + 4), (uint)riRelative);   // → itself

        string path = WriteTempHive(dir, buf, "cyclic");
        using var hive = RegistryHive.Open(path);
        Assert.Throws<InvalidDataException>(() => hive.RootKey.GetSubKeyNames());
    }

    // =====================================================================
    // Classification matrix + target extraction
    // =====================================================================

    private static (string Classification, string Evidence) Classify(
        string target, params string[] detections) =>
        PersistenceClassification.Classify(target, detections, _ => false, _ => null);

    [Fact]
    public void Classify_ExactDetectionMatch_Attributes()
    {
        var (classification, evidence) = Classify(@"C:\Temp\evil.exe", @"C:\Temp\evil.exe");
        Assert.Equal("attributed-to-detection", classification);
        Assert.Contains("exactly matches", evidence);
    }

    [Fact]
    public void Classify_FilenameLevelMatch_AttributesAndSaysSo()
    {
        // Same payload name, different directory; the detection itself sits
        // in a user-writable location, so filename-level attribution holds.
        var (classification, evidence) = Classify(@"C:\Users\Bob\Downloads\evil.exe", @"C:\Temp\evil.exe");
        Assert.Equal("attributed-to-detection", classification);
        Assert.Contains("filename level only", evidence);
    }

    [Fact]
    public void Classify_FilenameMatchFromSystemDir_DoesNotAttribute()
    {
        // Same file name, but the detection lives in a system directory:
        // filename alone is far too weak there, so no attribution.
        var (classification, _) = Classify(@"C:\Temp\evil.exe", @"C:\Windows\System32\evil.exe");
        Assert.Equal("suspicious-location", classification);
    }

    [Fact]
    public void Classify_TempExecutable_IsSuspiciousLocation()
    {
        var (classification, evidence) = Classify(@"C:\Users\Bob\AppData\Local\Temp\run.exe");
        Assert.Equal("suspicious-location", classification);
        Assert.Contains("user-writable", evidence);
    }

    [Fact]
    public void Classify_WindowsPath_IsKnownSystemLocation()
    {
        var (classification, _) = Classify(@"C:\Windows\System32\svchost.exe");
        Assert.Equal("known-system-location", classification);
    }

    [Fact]
    public void Classify_OtherPath_IsUnattributed()
    {
        var (classification, _) = Classify(@"D:\Tools\thing.exe");
        Assert.Equal("unattributed", classification);
    }

    [Fact]
    public void Classify_SignerPresence_IsReportedAsPresenceOnly()
    {
        var (_, withSignature) = PersistenceClassification.Classify(
            @"C:\Windows\System32\svchost.exe", Array.Empty<string>(), _ => false, _ => true);
        Assert.Contains("An Authenticode signature is present on the target (presence only — not validated)", withSignature);

        var (_, withoutSignature) = PersistenceClassification.Classify(
            @"C:\Windows\System32\svchost.exe", Array.Empty<string>(), _ => false, _ => false);
        Assert.Contains("Authenticode signature found on the target", withoutSignature);

        var (_, unknown) = PersistenceClassification.Classify(
            @"C:\Windows\System32\svchost.exe", Array.Empty<string>(), _ => false, _ => null);
        Assert.DoesNotContain("Authenticode", unknown);
    }

    [Theory]
    [InlineData("\"C:\\Program Files\\app.exe\" /quiet", @"C:\Program Files\app.exe")]
    [InlineData("C:\\Temp\\evil.exe /silent", @"C:\Temp\evil.exe")]
    [InlineData("C:\\Temp\\evil.exe", @"C:\Temp\evil.exe")]
    [InlineData("app.exe -x", "app.exe")]
    [InlineData("C:\\noext", @"C:\noext")]
    [InlineData("rundll32.exe shell32.dll,Control_RunDLL", "rundll32.exe")]
    [InlineData("", "")]
    public void ExtractTargetPath_Cases(string command, string expected)
    {
        Assert.Equal(expected, PersistenceClassification.ExtractTargetPath(command));
    }

    // =====================================================================
    // Offline collection over a fixture installation
    // =====================================================================

    private static HKey BuildSoftwareHive()
    {
        var run = Key("Run");
        run.Values.Add(Sz("Evil", "\"C:\\Temp\\evil.exe\" /silent"));
        var runOnce = Key("RunOnce");
        runOnce.Values.Add(Sz("Once", "C:\\Temp\\once.exe"));
        var softwareCurrent = Key("CurrentVersion", run, runOnce);

        var winlogon = Key("Winlogon");
        winlogon.Values.Add(Sz("Shell", "explorer.exe"));                              // default → no entry
        winlogon.Values.Add(Sz("Userinit", @"C:\Windows\system32\userinit.exe,"));     // default → no entry
        var windowsKey = Key("Windows");
        windowsKey.Values.Add(Sz("AppInit_DLLs", ""));                                 // empty → no entry
        var notepad = Key("notepad.exe");
        notepad.Values.Add(Sz("Debugger", @"C:\Temp\dbg.exe"));
        var ifeo = Key("Image File Execution Options", notepad);
        var ntCurrent = Key("CurrentVersion", winlogon, windowsKey, ifeo);

        var paths = Key("Paths");
        paths.Values.Add(Dword(@"C:\Temp", 0));   // the excluded path is the value NAME
        var defender = Key("Windows Defender", Key("Exclusions", paths));

        return Key("ROOT", Key("Microsoft",
            Key("Windows", softwareCurrent),
            Key("Windows NT", ntCurrent),
            defender));
    }

    private static HKey BuildSystemHive()
    {
        var evilSvc = Key("EvilSvc");
        evilSvc.Values.Add(Sz("ImagePath", @"C:\Windows\System32\drivers\evil.sys"));
        evilSvc.Values.Add(Dword("Type", 1));    // kernel driver
        evilSvc.Values.Add(Dword("Start", 2));
        var goodSvc = Key("GoodSvc");
        goodSvc.Values.Add(Sz("ImagePath", @"C:\Windows\System32\good.exe"));
        goodSvc.Values.Add(Dword("Type", 16));   // Win32 service
        goodSvc.Values.Add(Dword("Start", 2));
        var noImage = Key("NoImageSvc");
        noImage.Values.Add(Dword("Type", 16));   // no ImagePath → skipped

        return Key("ROOT", Key("ControlSet001", Key("Services", evilSvc, goodSvc, noImage)));
    }

    private static HKey BuildBobUserHive()
    {
        var run = Key("Run");
        run.Values.Add(Sz("BobRun", @"C:\Temp\bob.exe"));
        return Key("ROOT", Key("Software", Key("Microsoft", Key("Windows", Key("CurrentVersion", run)))));
    }

    private static string MakeDir(string root, params string[] parts)
    {
        string path = root;
        foreach (string part in parts) path = Path.Combine(path, part);
        Directory.CreateDirectory(path);
        return path;
    }

    [Fact]
    public void LooksLikeWindowsInstall_DetectsFixtureAndRejectsEmptyDir()
    {
        using var fixture = BuildFixtureInstall();
        Assert.True(OfflinePersistence.LooksLikeWindowsInstall(fixture.Root, out string reason));
        Assert.Contains("SOFTWARE", reason);

        using var empty = new TempDir();
        Assert.False(OfflinePersistence.LooksLikeWindowsInstall(empty.Root, out string noReason));
        Assert.Contains("does not look like a Windows installation", noReason);
    }

    private static TempDir BuildFixtureInstall()
    {
        var dir = new TempDir();
        string root = dir.Root;

        string config = MakeDir(root, "Windows", "System32", "config");
        File.WriteAllBytes(Path.Combine(config, "SOFTWARE"), BuildHive(BuildSoftwareHive()));
        File.WriteAllBytes(Path.Combine(config, "SYSTEM"), BuildHive(BuildSystemHive()));

        string tasks = MakeDir(root, "Windows", "System32", "Tasks");
        File.WriteAllText(Path.Combine(tasks, "EvilTask"),
            "<Task version=\"1.2\" xmlns=\"http://schemas.microsoft.com/windows/2004/02/mit/task\">" +
            "<Actions Context=\"Author\"><Exec>" +
            "<Command>C:\\Temp\\task.exe</Command><Arguments>/run</Arguments>" +
            "</Exec></Actions></Task>");

        string etc = MakeDir(root, "Windows", "System32", "drivers", "etc");
        File.WriteAllText(Path.Combine(etc, "hosts"),
            "# a comment line\n\n0.0.0.0 evil.example.com\n127.0.0.1 localhost\n");

        string programDataStartup = MakeDir(root, "ProgramData", "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
        File.WriteAllText(Path.Combine(programDataStartup, "evil-startup.exe"), "not really an exe");
        File.WriteAllText(Path.Combine(programDataStartup, "desktop.ini"), "[.ShellClassInfo]");

        string alice = MakeDir(root, "Users", "Alice");
        File.WriteAllBytes(Path.Combine(alice, "NTUSER.DAT"), Encoding.ASCII.GetBytes("this is not a hive at all"));
        string aliceStartup = MakeDir(alice, "AppData", "Roaming", "Microsoft", "Windows", "Start Menu", "Programs", "Startup");
        File.WriteAllText(Path.Combine(aliceStartup, "alice-startup.bat"), "@echo off");

        string bob = MakeDir(root, "Users", "Bob");
        File.WriteAllBytes(Path.Combine(bob, "NTUSER.DAT"), BuildHive(BuildBobUserHive()));

        // The Run target, present on the TARGET disk (root\Temp), so the
        // offline existence check must find it via drive re-rooting.
        string temp = MakeDir(root, "Temp");
        File.WriteAllText(Path.Combine(temp, "evil.exe"), "payload placeholder");

        return dir;
    }

    [Fact]
    public void Collect_OverFixtureInstall_FindsEverySource()
    {
        using var fixture = BuildFixtureInstall();
        OfflineInvestigationData data = OfflinePersistence.Collect(fixture.Root);

        // a. SOFTWARE Run / RunOnce.
        PersistenceEntryInfo evil = Assert.Single(data.Entries,
            e => e.Id == @"offline:SOFTWARE:Microsoft\Windows\CurrentVersion\Run::Evil");
        Assert.Equal("registry-run", evil.Kind);
        Assert.Equal(@"C:\Temp\evil.exe", evil.TargetPath);
        Assert.True(evil.TargetExists);   // re-rooted onto the fixture's Temp folder
        Assert.Equal("suspicious-location", evil.Classification);

        PersistenceEntryInfo once = Assert.Single(data.Entries,
            e => e.Id == @"offline:SOFTWARE:Microsoft\Windows\CurrentVersion\RunOnce::Once");
        Assert.Equal("registry-run-once", once.Kind);

        // Legit Winlogon defaults and the empty AppInit_DLLs are NOT findings.
        Assert.DoesNotContain(data.Entries, e => e.Name is "Winlogon Shell" or "Winlogon Userinit");
        Assert.DoesNotContain(data.Entries, e => e.Kind == "app-init");

        // IFEO debugger.
        PersistenceEntryInfo ifeo = Assert.Single(data.Entries, e => e.Kind == "ifeo-debugger");
        Assert.Equal("notepad.exe", ifeo.Name);
        Assert.Equal(@"C:\Temp\dbg.exe", ifeo.TargetPath);

        // c. Services: Type 1 → driver, Type 16 → service, no ImagePath → skipped.
        PersistenceEntryInfo evilSvc = Assert.Single(data.Entries, e => e.Id == "offline:service:EvilSvc");
        Assert.Equal("driver", evilSvc.Kind);
        PersistenceEntryInfo goodSvc = Assert.Single(data.Entries, e => e.Id == "offline:service:GoodSvc");
        Assert.Equal("service", goodSvc.Kind);
        Assert.DoesNotContain(data.Entries, e => e.Name == "NoImageSvc");

        // d. Scheduled task: command + arguments.
        PersistenceEntryInfo task = Assert.Single(data.Entries, e => e.Id == @"offline:task:EvilTask");
        Assert.Equal("scheduled-task", task.Kind);
        Assert.Equal(@"C:\Temp\task.exe /run", task.Target);
        Assert.Equal(@"C:\Temp\task.exe", task.TargetPath);

        // e. Startup folders, with desktop.ini skipped.
        Assert.Contains(data.Entries, e => e.Kind == "startup-folder" && e.Name == "evil-startup.exe");
        Assert.Contains(data.Entries, e => e.Kind == "startup-folder" && e.Name == "alice-startup.bat");
        Assert.DoesNotContain(data.Entries, e => e.Name == "desktop.ini");

        // f. Bob's per-user Run entry; Alice's corrupt NTUSER.DAT is a Note.
        PersistenceEntryInfo bob = Assert.Single(data.Entries,
            e => e.Id.StartsWith("offline:NTUSER:Bob:", StringComparison.Ordinal));
        Assert.Contains("Bob", bob.Location);
        Assert.Equal(@"C:\Temp\bob.exe", bob.TargetPath);
        Assert.Contains(data.Notes, n => n.Contains("NTUSER.DAT") && n.Contains("Alice"));

        // g. Hosts entries.
        Assert.Contains(data.Entries, e => e.Kind == "hosts-entry" && e.Name.Contains("evil.example.com"));

        // b. Defender exclusion is a security finding, not an entry.
        Assert.Contains(data.SecurityFindings,
            f => f.Contains(@"Defender exclusion present in offline SOFTWARE hive: C:\Temp"));
        Assert.DoesNotContain(data.Entries, e => e.Kind == "defender-exclusion");
    }

    [Fact]
    public void Collect_OverCorruptSoftwareHive_NotesAndContinues()
    {
        using var dir = new TempDir();
        string config = MakeDir(dir.Root, "Windows", "System32", "config");
        File.WriteAllBytes(Path.Combine(config, "SOFTWARE"), Encoding.ASCII.GetBytes("garbage, not a hive"));
        File.WriteAllBytes(Path.Combine(config, "SYSTEM"), BuildHive(BuildSystemHive()));

        OfflineInvestigationData data = OfflinePersistence.Collect(dir.Root);
        Assert.Contains(data.Notes, n => n.StartsWith("SOFTWARE hive could not be parsed:"));
        // The SYSTEM source still collected despite the dead SOFTWARE hive.
        Assert.Contains(data.Entries, e => e.Id == "offline:service:EvilSvc");
    }
}

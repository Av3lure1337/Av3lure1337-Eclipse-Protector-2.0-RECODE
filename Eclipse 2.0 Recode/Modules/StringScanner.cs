using System.Text;

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Character encoding of the located string literal.
/// </summary>
public enum StringEncodingType
{
    Ascii,
    Unicode16
}

/// <summary>
/// A located string literal candidate for obfuscation.
/// </summary>
public readonly struct FoundString
{
    public FoundString(int fileOffset, uint rva, int length, StringEncodingType encodingType, string originalValue)
    {
        FileOffset = fileOffset;
        Rva = rva;
        Length = length;
        EncodingType = encodingType;
        OriginalValue = originalValue;
    }

    /// <summary>Offset of the first character byte in the file buffer.</summary>
    public int FileOffset { get; }

    /// <summary>RVA of the first character.</summary>
    public uint Rva { get; }

    /// <summary>Length in bytes (NOT counting the null terminator).</summary>
    public int Length { get; }

    /// <summary>ASCII or UTF-16 Unicode.</summary>
    public StringEncodingType EncodingType { get; }

    /// <summary>Original string value read from the binary.</summary>
    public string OriginalValue { get; }
}

/// <summary>
/// Scans PE data sections (.rdata, .data) for safe user string literals,
/// automatically excluding system import/export/delay-import tables, DLL names, API names,
/// exception tables, relocations, and metadata directories.
/// </summary>
public sealed class StringScanner
{
    private const int MinLength = 4;
    private const int MaxLength = 8192;

    private const uint ScnMemExecute = 0x20000000;

    private readonly RelocationMap _relocations;

    public StringScanner(RelocationMap relocations)
    {
        _relocations = relocations;
    }

    /// <summary>
    /// Scans all non-executable data sections for safe ASCII and UTF-16 strings.
    /// </summary>
    public List<FoundString> Scan(PeImage image)
    {
        var results = new List<FoundString>();
        var buffer = image.Buffer;
        var scannedRanges = new HashSet<int>();
        var excludedRvas = BuildExclusionRanges(image);

        for (var i = 0; i < image.NumberOfSections; i++)
        {
            var section = image.GetSection(i);

            // Skip executable sections (code)
            var isExecutable = (section.Characteristics & ScnMemExecute) != 0;
            if (isExecutable)
                continue;

            var start = (int)section.PointerToRawData;
            var rawSize = (int)section.SizeOfRawData;
            var endExclusive = Math.Min(start + rawSize, buffer.Length);

            if (start <= 0 || start >= endExclusive)
                continue;

            // 1. Scan 8-bit ASCII strings
            ScanAsciiStrings(image, section, start, endExclusive, results, scannedRanges, excludedRvas);

            // 2. Scan 16-bit UTF-16 (Unicode wide) strings
            ScanUnicodeStrings(image, section, start, endExclusive, results, scannedRanges, excludedRvas);
        }

        return results;
    }

    private void ScanAsciiStrings(
        PeImage image,
        SectionInfo section,
        int start,
        int endExclusive,
        List<FoundString> results,
        HashSet<int> scannedRanges,
        List<(uint Start, uint End)> excludedRvas)
    {
        var buffer = image.Buffer;
        var cursor = start;

        while (cursor < endExclusive)
        {
            if (!IsAsciiPrintable(buffer[cursor]))
            {
                cursor++;
                continue;
            }

            var runStart = cursor;
            while (cursor < endExclusive && IsAsciiPrintable(buffer[cursor]))
                cursor++;

            var isNullTerminated = cursor < endExclusive && buffer[cursor] == 0;
            var length = cursor - runStart;

            if (isNullTerminated && length >= MinLength && length <= MaxLength)
            {
                var rva = section.VirtualAddress + (uint)(runStart - start);

                if (!IsExcluded(rva, (uint)length, excludedRvas) && !_relocations.IntersectsRange(rva, length))
                {
                    var str = Encoding.ASCII.GetString(buffer, runStart, length);
                    if (!IsSystemString(str))
                    {
                        if (scannedRanges.Add(runStart))
                        {
                            results.Add(new FoundString(runStart, rva, length, StringEncodingType.Ascii, str));
                        }
                    }
                }
            }

            cursor++;
        }
    }

    private void ScanUnicodeStrings(
        PeImage image,
        SectionInfo section,
        int start,
        int endExclusive,
        List<FoundString> results,
        HashSet<int> scannedRanges,
        List<(uint Start, uint End)> excludedRvas)
    {
        var buffer = image.Buffer;
        var cursor = start;

        while (cursor + 4 <= endExclusive)
        {
            if (!IsAsciiPrintable(buffer[cursor]) || buffer[cursor + 1] != 0)
            {
                cursor += 2;
                continue;
            }

            var runStart = cursor;
            while (cursor + 2 <= endExclusive && IsAsciiPrintable(buffer[cursor]) && buffer[cursor + 1] == 0)
                cursor += 2;

            var isNullTerminated = cursor + 2 <= endExclusive && buffer[cursor] == 0 && buffer[cursor + 1] == 0;
            var byteLength = cursor - runStart;
            var charCount = byteLength / 2;

            if (isNullTerminated && charCount >= MinLength && charCount <= MaxLength)
            {
                var rva = section.VirtualAddress + (uint)(runStart - start);

                if (!IsExcluded(rva, (uint)byteLength, excludedRvas) && !_relocations.IntersectsRange(rva, byteLength))
                {
                    var str = Encoding.Unicode.GetString(buffer, runStart, byteLength);
                    if (!IsSystemString(str))
                    {
                        if (scannedRanges.Add(runStart))
                        {
                            results.Add(new FoundString(runStart, rva, byteLength, StringEncodingType.Unicode16, str));
                        }
                    }
                }
            }

            cursor += 2;
        }
    }

    private static bool IsAsciiPrintable(byte b) =>
        (b >= 0x20 && b <= 0x7E) || b == 0x09 || b == 0x0A || b == 0x0D;

    private static bool IsSystemString(string s)
    {
        var lower = s.ToLowerInvariant();
        if (lower.EndsWith(".dll") || lower.EndsWith(".drv") || lower.EndsWith(".sys") || lower.EndsWith(".exe"))
            return true;
        if (lower.StartsWith("api-ms-") || lower.StartsWith("ext-ms-") || lower.StartsWith("ntdll") || lower.StartsWith("kernel"))
            return true;
        if (lower.Contains("corerelease") || lower.Contains("visual studio") || lower.Contains("msvc"))
            return true;
        return false;
    }

    private static bool IsExcluded(uint rva, uint length, List<(uint Start, uint End)> excludedRvas)
    {
        var end = rva + length;
        foreach (var (exStart, exEnd) in excludedRvas)
        {
            if (rva < exEnd && end > exStart)
                return true;
        }
        return false;
    }

    private static List<(uint Start, uint End)> BuildExclusionRanges(PeImage image)
    {
        var ranges = new List<(uint Start, uint End)>();
        var buffer = image.Buffer;

        // 1. All Data Directories
        for (var i = 0; i < 16; i++)
        {
            var (dirRva, dirSize) = image.GetDataDirectory(i);
            if (dirRva != 0 && dirSize != 0)
            {
                ranges.Add((dirRva, dirRva + dirSize));
            }
        }

        // 2. Import Directory (Directory 1) referenced strings (DLL names and Import by Name strings)
        var (importRva, importSize) = image.GetDataDirectory(1);
        if (importRva != 0)
        {
            var descOffset = image.RvaToOffset(importRva);
            if (descOffset >= 0)
            {
                while (descOffset + 20 <= buffer.Length)
                {
                    var nameRva = ReadUInt32(buffer, descOffset + 12);
                    var firstThunkRva = ReadUInt32(buffer, descOffset + 16);
                    var originalFirstThunkRva = ReadUInt32(buffer, descOffset + 0);

                    if (nameRva == 0 && firstThunkRva == 0)
                        break;

                    if (nameRva != 0)
                        ranges.Add((nameRva, nameRva + 256));

                    var thunkRva = originalFirstThunkRva != 0 ? originalFirstThunkRva : firstThunkRva;
                    if (thunkRva != 0)
                    {
                        var thunkOffset = image.RvaToOffset(thunkRva);
                        if (thunkOffset >= 0)
                        {
                            var step = image.Is64Bit ? 8 : 4;
                            var cursor = thunkOffset;
                            while (cursor + step <= buffer.Length)
                            {
                                var thunkVal = image.Is64Bit ? ReadUInt64(buffer, cursor) : ReadUInt32(buffer, cursor);
                                if (thunkVal == 0) break;
                                var isOrdinal = image.Is64Bit ? (thunkVal & 0x8000000000000000UL) != 0 : (thunkVal & 0x80000000U) != 0;
                                if (!isOrdinal)
                                {
                                    var ibnRva = (uint)(thunkVal & 0x7FFFFFFF);
                                    ranges.Add((ibnRva, ibnRva + 128));
                                }
                                cursor += step;
                            }
                        }
                    }

                    descOffset += 20;
                }
            }
        }

        // 3. Delay Import Directory (Directory 13)
        var (delayRva, delaySize) = image.GetDataDirectory(13);
        if (delayRva != 0)
        {
            var delayOffset = image.RvaToOffset(delayRva);
            if (delayOffset >= 0)
            {
                var cursor = delayOffset;
                while (cursor + 32 <= buffer.Length)
                {
                    var dllNameRva = ReadUInt32(buffer, cursor + 4);
                    var intRva = ReadUInt32(buffer, cursor + 16);
                    if (dllNameRva == 0 && intRva == 0) break;

                    if (dllNameRva != 0)
                        ranges.Add((dllNameRva, dllNameRva + 256));

                    if (intRva != 0)
                    {
                        var intOffset = image.RvaToOffset(intRva);
                        if (intOffset >= 0)
                        {
                            var step = image.Is64Bit ? 8 : 4;
                            var thunkCur = intOffset;
                            while (thunkCur + step <= buffer.Length)
                            {
                                var thunkVal = image.Is64Bit ? ReadUInt64(buffer, thunkCur) : ReadUInt32(buffer, thunkCur);
                                if (thunkVal == 0) break;
                                var isOrdinal = image.Is64Bit ? (thunkVal & 0x8000000000000000UL) != 0 : (thunkVal & 0x80000000U) != 0;
                                if (!isOrdinal)
                                {
                                    var ibnRva = (uint)(thunkVal & 0x7FFFFFFF);
                                    ranges.Add((ibnRva, ibnRva + 128));
                                }
                                thunkCur += step;
                            }
                        }
                    }

                    cursor += 32;
                }
            }
        }

        return ranges;
    }

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));

    private static ulong ReadUInt64(byte[] data, int offset) =>
        ReadUInt32(data, offset) | ((ulong)ReadUInt32(data, offset + 4) << 32);
}

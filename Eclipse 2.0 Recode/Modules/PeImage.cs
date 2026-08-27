using System.Text;

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Minimal PE file parser (native x86/x64) sufficient for working with the
/// import table. Keeps the whole file in memory as a byte buffer so data can be
/// mutated and saved back.
///
/// Header navigation mirrors Astral-PE (DosX-dev/Astral-PE):
/// e_lfanew -> Optional Header -> Data Directory -> Import Directory.
/// </summary>
public sealed class PeImage
{
    // Offsets / signatures from the PE specification (winnt.h).
    private const int DosHeaderLfanewOffset = 0x3C;   // e_lfanew
    private const ushort DosSignature = 0x5A4D;        // 'MZ'
    private const uint NtSignature = 0x00004550;       // 'PE\0\0'

    private const ushort Magic32 = 0x10B;              // PE32
    private const ushort Magic64 = 0x20B;              // PE32+

    // COFF File Header
    private const int NumberOfSectionsOffset = 0x06;   // relative to NT header + 4
    private const int SizeOfOptionalHeaderOffset = 0x14;

    // Data Directory: import table index
    private const int ImportDirectoryIndex = 1;
    private const int DataDirectoryEntrySize = 8;      // RVA(4) + Size(4)

    // IMAGE_SECTION_HEADER
    private const int SectionHeaderSize = 0x28;
    private const int SectionNameOffset = 0x00;
    private const int SectionVirtualSizeOffset = 0x08;
    private const int SectionVirtualAddressOffset = 0x0C;
    private const int SectionSizeOfRawDataOffset = 0x10;
    private const int SectionPointerToRawDataOffset = 0x14;
    private const int SectionCharacteristicsOffset = 0x24;

    private byte[] _data;

    private readonly int _ntHeaderOffset;
    private readonly int _optionalHeaderOffset;
    private ushort _numberOfSections;
    private readonly ushort _sizeOfOptionalHeader;
    private readonly int _sectionTableOffset;
    private readonly bool _is64Bit;

    private PeImage(byte[] data, int ntHeaderOffset, int optionalHeaderOffset,
        ushort numberOfSections, ushort sizeOfOptionalHeader, int sectionTableOffset, bool is64Bit)
    {
        _data = data;
        _ntHeaderOffset = ntHeaderOffset;
        _optionalHeaderOffset = optionalHeaderOffset;
        _numberOfSections = numberOfSections;
        _sizeOfOptionalHeader = sizeOfOptionalHeader;
        _sectionTableOffset = sectionTableOffset;
        _is64Bit = is64Bit;
    }

    public byte[] Buffer => _data;

    public bool Is64Bit => _is64Bit;

    /// <summary>
    /// Loads and parses a PE file. Throws <see cref="InvalidDataException"/>
    /// if the structure is not a valid PE.
    /// </summary>
    public static PeImage Load(string path)
    {
        var data = File.ReadAllBytes(path);
        return Parse(data);
    }

    public static PeImage Parse(byte[] data)
    {
        if (data.Length < 0x40)
            throw new InvalidDataException("File is too small to be a valid PE.");

        if (ReadUInt16(data, 0) != DosSignature)
            throw new InvalidDataException("Missing MZ signature (not a PE file).");

        var ntHeaderOffset = (int)ReadUInt32(data, DosHeaderLfanewOffset);
        if (ntHeaderOffset <= 0 || ntHeaderOffset + 0x18 > data.Length)
            throw new InvalidDataException("Invalid e_lfanew (NT header offset out of range).");

        if (ReadUInt32(data, ntHeaderOffset) != NtSignature)
            throw new InvalidDataException("Missing PE signature.");

        var numberOfSections = ReadUInt16(data, ntHeaderOffset + NumberOfSectionsOffset);
        var sizeOfOptionalHeader = ReadUInt16(data, ntHeaderOffset + SizeOfOptionalHeaderOffset);

        // NT signature (4) + COFF File Header (20) = 24 (0x18)
        var optionalHeaderOffset = ntHeaderOffset + 0x18;
        if (optionalHeaderOffset + 2 > data.Length)
            throw new InvalidDataException("Optional header out of range.");

        var magic = ReadUInt16(data, optionalHeaderOffset);
        var is64Bit = magic switch
        {
            Magic32 => false,
            Magic64 => true,
            _ => throw new InvalidDataException($"Unsupported Optional Header magic: 0x{magic:X}.")
        };

        var sectionTableOffset = optionalHeaderOffset + sizeOfOptionalHeader;
        if (sectionTableOffset + numberOfSections * SectionHeaderSize > data.Length)
            throw new InvalidDataException("Section table out of range.");

        return new PeImage(data, ntHeaderOffset, optionalHeaderOffset,
            numberOfSections, sizeOfOptionalHeader, sectionTableOffset, is64Bit);
    }

    /// <summary>Import table RVA (Data Directory[1]).</summary>
    public uint ImportDirectoryRva
    {
        get
        {
            // In PE32 the Data Directory starts at offset 0x60, in PE32+ at 0x70.
            var dataDirectoryOffset = _optionalHeaderOffset + (_is64Bit ? 0x70 : 0x60);
            return ReadUInt32(_data, dataDirectoryOffset + ImportDirectoryIndex * DataDirectoryEntrySize);
        }
    }

    /// <summary>
    /// Converts an RVA to a file offset using:
    /// fileOffset = PointerToRawData + (RVA - VirtualAddress),
    /// where the section is chosen by the range [VirtualAddress; VirtualAddress + size).
    /// Returns -1 when the RVA does not fall inside any section.
    /// </summary>
    public int RvaToOffset(uint rva)
    {
        for (var i = 0; i < _numberOfSections; i++)
        {
            var sectionOffset = _sectionTableOffset + i * SectionHeaderSize;

            var virtualAddress = ReadUInt32(_data, sectionOffset + SectionVirtualAddressOffset);
            var virtualSize = ReadUInt32(_data, sectionOffset + SectionVirtualSizeOffset);
            var rawSize = ReadUInt32(_data, sectionOffset + SectionSizeOfRawDataOffset);
            var pointerToRawData = ReadUInt32(_data, sectionOffset + SectionPointerToRawDataOffset);

            // Some sections have VirtualSize = 0, then fall back to RawSize.
            var size = Math.Max(virtualSize, rawSize);

            if (rva >= virtualAddress && rva < virtualAddress + size)
            {
                var offset = pointerToRawData + (rva - virtualAddress);
                return offset <= _data.Length ? (int)offset : -1;
            }
        }

        return -1;
    }

    /// <summary>Reads a null-terminated ASCII string starting at the offset.</summary>
    public string ReadAsciiString(int offset)
    {
        var end = offset;
        while (end < _data.Length && _data[end] != 0)
            end++;

        return Encoding.ASCII.GetString(_data, offset, end - offset);
    }

    /// <summary>
    /// Returns the number of consecutive 0x00 padding bytes right after the
    /// null terminator of the string at <paramref name="offset"/>. This is the
    /// free room available to grow the string without shifting other data.
    /// </summary>
    public int GetTrailingPadding(int offset)
    {
        var cursor = offset;
        while (cursor < _data.Length && _data[cursor] != 0)
            cursor++;

        // cursor now points at the null terminator; count zero bytes after it.
        var padding = 0;
        var p = cursor + 1;
        while (p < _data.Length && _data[p] == 0)
        {
            padding++;
            p++;
        }

        return padding;
    }

    /// <summary>
    /// Overwrites an ASCII string at <paramref name="offset"/> with
    /// <paramref name="value"/> and writes a trailing null terminator.
    /// The caller must guarantee there is enough room (original length plus
    /// available padding) so neighbouring data is not shifted.
    /// </summary>
    public void WriteAsciiStringZ(int offset, string value)
    {
        var bytes = Encoding.ASCII.GetBytes(value);
        Array.Copy(bytes, 0, _data, offset, bytes.Length);
        _data[offset + bytes.Length] = 0;
    }

    public void WriteUInt32(int offset, uint value)
    {
        _data[offset] = (byte)(value & 0xFF);
        _data[offset + 1] = (byte)((value >> 8) & 0xFF);
        _data[offset + 2] = (byte)((value >> 16) & 0xFF);
        _data[offset + 3] = (byte)((value >> 24) & 0xFF);
    }

    // ---- Header field accessors needed for PE surgery (section injection, ----
    // ---- entry-point redirection, relocation analysis). ----

    // Optional Header field offsets (relative to _optionalHeaderOffset).
    private const int OptAddressOfEntryPointOffset = 0x10; // both PE32/PE32+
    private const int OptSectionAlignmentOffset = 0x20;
    private const int OptFileAlignmentOffset = 0x24;
    private const int OptSizeOfImageOffset = 0x38;
    // ImageBase differs: PE32 = 0x1C (4 bytes), PE32+ = 0x18 (8 bytes).

    // Data directory indices.
    public const int DirectoryBaseReloc = 5;
    public const int DirectoryTls = 9;

    public int NtHeaderOffset => _ntHeaderOffset;
    public int OptionalHeaderOffset => _optionalHeaderOffset;
    public int SectionTableOffset => _sectionTableOffset;
    public ushort NumberOfSections => _numberOfSections;

    public uint AddressOfEntryPoint
    {
        get => ReadUInt32(_data, _optionalHeaderOffset + OptAddressOfEntryPointOffset);
        set => WriteUInt32(_optionalHeaderOffset + OptAddressOfEntryPointOffset, value);
    }

    public uint SectionAlignment => ReadUInt32(_data, _optionalHeaderOffset + OptSectionAlignmentOffset);
    public uint FileAlignment => ReadUInt32(_data, _optionalHeaderOffset + OptFileAlignmentOffset);

    public uint SizeOfImage
    {
        get => ReadUInt32(_data, _optionalHeaderOffset + OptSizeOfImageOffset);
        set => WriteUInt32(_optionalHeaderOffset + OptSizeOfImageOffset, value);
    }

    public uint SizeOfHeaders
    {
        get => ReadUInt32(_data, _optionalHeaderOffset + 0x3C);
        set => WriteUInt32(_optionalHeaderOffset + 0x3C, value);
    }

    public uint CheckSum
    {
        get => ReadUInt32(_data, _optionalHeaderOffset + 0x40);
        set => WriteUInt32(_optionalHeaderOffset + 0x40, value);
    }

    public ushort DllCharacteristics
    {
        get => ReadUInt16(_data, _optionalHeaderOffset + 0x46);
        set => WriteUInt16(_optionalHeaderOffset + 0x46, value);
    }

    public ulong ImageBase =>
        _is64Bit
            ? ReadUInt64(_data, _optionalHeaderOffset + 0x18)
            : ReadUInt32(_data, _optionalHeaderOffset + 0x1C);

    /// <summary>Reads a data directory entry (RVA + Size).</summary>
    public (uint Rva, uint Size) GetDataDirectory(int index)
    {
        var dataDirectoryOffset = _optionalHeaderOffset + (_is64Bit ? 0x70 : 0x60);
        var entry = dataDirectoryOffset + index * DataDirectoryEntrySize;
        return (ReadUInt32(_data, entry), ReadUInt32(_data, entry + 4));
    }

    public void SetDataDirectory(int index, uint rva, uint size)
    {
        var dataDirectoryOffset = _optionalHeaderOffset + (_is64Bit ? 0x70 : 0x60);
        var entry = dataDirectoryOffset + index * DataDirectoryEntrySize;
        WriteUInt32(entry, rva);
        WriteUInt32(entry + 4, size);
    }

    public void SetNumberOfSections(ushort value)
    {
        _data[_ntHeaderOffset + NumberOfSectionsOffset] = (byte)(value & 0xFF);
        _data[_ntHeaderOffset + NumberOfSectionsOffset + 1] = (byte)((value >> 8) & 0xFF);
        _numberOfSections = value;
    }

    /// <summary>Returns the header info for section by index.</summary>
    public SectionInfo GetSection(int index)
    {
        var o = _sectionTableOffset + index * SectionHeaderSize;
        return new SectionInfo
        {
            HeaderOffset = o,
            Name = Encoding.ASCII.GetString(_data, o + SectionNameOffset, 8).TrimEnd('\0'),
            VirtualSize = ReadUInt32(_data, o + SectionVirtualSizeOffset),
            VirtualAddress = ReadUInt32(_data, o + SectionVirtualAddressOffset),
            SizeOfRawData = ReadUInt32(_data, o + SectionSizeOfRawDataOffset),
            PointerToRawData = ReadUInt32(_data, o + SectionPointerToRawDataOffset),
            Characteristics = ReadUInt32(_data, o + SectionCharacteristicsOffset)
        };
    }

    /// <summary>Makes a section writable by ORing IMAGE_SCN_MEM_WRITE (0x80000000).</summary>
    public void MakeSectionWritable(int index)
    {
        var o = _sectionTableOffset + index * SectionHeaderSize + SectionCharacteristicsOffset;
        var ch = ReadUInt32(_data, o) | 0x80000000u;
        WriteUInt32(o, ch);
    }

    /// <summary>Sets the 8-byte name of a section header by index.</summary>
    public void SetSectionName(int index, string name)
    {
        if (index < 0 || index >= _numberOfSections)
            return;

        var headerOffset = _sectionTableOffset + index * SectionHeaderSize;
        var nameBytes = Encoding.ASCII.GetBytes(name);

        for (var i = 0; i < 8; i++)
        {
            _data[headerOffset + i] = i < nameBytes.Length ? nameBytes[i] : (byte)0;
        }
    }

    /// <summary>Renames every section in the section table to the specified name.</summary>
    public void RenameAllSections(string name = ".eclipse")
    {
        for (var i = 0; i < _numberOfSections; i++)
        {
            SetSectionName(i, name);
        }
    }

    /// <summary>Replaces the whole underlying buffer (used after growing the file).</summary>
    public void ReplaceBuffer(byte[] newData) => _data = newData;

    public void WriteUInt16(int offset, ushort value)
    {
        _data[offset] = (byte)(value & 0xFF);
        _data[offset + 1] = (byte)((value >> 8) & 0xFF);
    }

    public static uint Align(uint value, uint alignment) =>
        alignment == 0 ? value : (value + alignment - 1) / alignment * alignment;

    private static ulong ReadUInt64(byte[] data, int offset) =>
        ReadUInt32(data, offset) | ((ulong)ReadUInt32(data, offset + 4) << 32);

    public void Save(string path) => File.WriteAllBytes(path, _data);

    private static ushort ReadUInt16(byte[] data, int offset) =>
        (ushort)(data[offset] | (data[offset + 1] << 8));

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));
}
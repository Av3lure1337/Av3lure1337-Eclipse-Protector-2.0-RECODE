namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Parses the base relocation directory (.reloc) and exposes a fast lookup of
/// which RVAs are targeted by relocations. Any byte covered by a relocation is
/// pointer-bearing data and must never be treated as an encryptable string.
/// </summary>
public sealed class RelocationMap
{
    private readonly HashSet<uint> _relocatedRvas = new();

    public int Count => _relocatedRvas.Count;

    /// <summary>Builds the map from the image's base relocation directory.</summary>
    public static RelocationMap Build(PeImage image)
    {
        var map = new RelocationMap();

        var (dirRva, dirSize) = image.GetDataDirectory(PeImage.DirectoryBaseReloc);
        if (dirRva == 0 || dirSize == 0)
            return map; // no relocations (e.g. stripped) -> empty map

        var offset = image.RvaToOffset(dirRva);
        if (offset < 0)
            return map;

        var buffer = image.Buffer;
        var end = offset + (int)dirSize;
        if (end > buffer.Length)
            end = buffer.Length;

        // Walk IMAGE_BASE_RELOCATION blocks: { PageRVA(4), BlockSize(4), entries[] }.
        var cursor = offset;
        while (cursor + 8 <= end)
        {
            var pageRva = ReadUInt32(buffer, cursor);
            var blockSize = ReadUInt32(buffer, cursor + 4);

            if (blockSize < 8 || cursor + (int)blockSize > end)
                break;

            var entryCount = ((int)blockSize - 8) / 2;
            var entryPtr = cursor + 8;

            for (var i = 0; i < entryCount; i++)
            {
                var entry = ReadUInt16(buffer, entryPtr + i * 2);
                var type = entry >> 12;
                var offsetInPage = (uint)(entry & 0x0FFF);

                // Type 0 (ABSOLUTE) is padding; skip it.
                if (type == 0)
                    continue;

                var targetRva = pageRva + offsetInPage;

                // Mark a conservative window (pointer size) as relocated.
                var pointerSize = image.Is64Bit ? 8u : 4u;
                for (uint b = 0; b < pointerSize; b++)
                    map._relocatedRvas.Add(targetRva + b);
            }

            cursor += (int)blockSize;
        }

        return map;
    }

    /// <summary>True if any byte in [rva, rva+length) is targeted by a relocation.</summary>
    public bool IntersectsRange(uint rva, int length)
    {
        for (var i = 0; i < length; i++)
        {
            if (_relocatedRvas.Contains(rva + (uint)i))
                return true;
        }

        return false;
    }

    private static ushort ReadUInt16(byte[] data, int offset) =>
        (ushort)(data[offset] | (data[offset + 1] << 8));

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));
}

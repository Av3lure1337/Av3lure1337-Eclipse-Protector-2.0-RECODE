using System.Text;

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Performs structural PE surgery on a <see cref="PeImage"/>: appending a brand
/// new section at the end of the file, patching the section table and updating
/// SizeOfImage. Used to host the encrypted string table + runtime decryptor stub.
/// </summary>
public static class PeSurgeon
{
    private const int SectionHeaderSize = 0x28;
    private const uint ScnCntInitializedData = 0x00000040;
    private const uint ScnMemExecute = 0x20000000;
    private const uint ScnMemRead = 0x40000000;
    private const uint ScnMemWrite = 0x80000000;

    /// <summary>Combined characteristics for a read/write/execute section.</summary>
    public const uint RwxCharacteristics =
        ScnCntInitializedData | ScnMemExecute | ScnMemRead | ScnMemWrite;

    /// <summary>
    /// Appends a new section carrying <paramref name="payload"/>. Returns the
    /// RVA where the payload was placed (start of the section).
    /// Throws <see cref="InvalidOperationException"/> if there is no room in the
    /// header for a new section entry.
    /// </summary>
    public static uint AddSection(PeImage image, string name, byte[] payload, uint characteristics)
    {
        if (name.Length > 8)
            throw new ArgumentException("Section name must be at most 8 characters.", nameof(name));

        var fileAlignment = image.FileAlignment;
        var sectionAlignment = image.SectionAlignment;
        var sectionCount = image.NumberOfSections;

        // 1. Make sure there is room for one more IMAGE_SECTION_HEADER between the
        // end of the current section table and the start of the first section's
        // raw data (headers live in the header area before any raw section data).
        var newHeaderOffset = image.SectionTableOffset + sectionCount * SectionHeaderSize;
        var firstRawData = uint.MaxValue;
        for (var i = 0; i < sectionCount; i++)
        {
            var s = image.GetSection(i);
            if (s.PointerToRawData != 0 && s.PointerToRawData < firstRawData)
                firstRawData = s.PointerToRawData;
        }

        if (firstRawData != uint.MaxValue && newHeaderOffset + SectionHeaderSize > firstRawData)
            throw new InvalidOperationException("Not enough header space to add a new section.");

        // 2. Compute the new section's virtual address (aligned, after the last
        // section in virtual space) and raw layout (aligned to file alignment).
        uint maxEndRva = 0;
        uint maxEndRaw = 0;
        for (var i = 0; i < sectionCount; i++)
        {
            var s = image.GetSection(i);
            var vsize = Math.Max(s.VirtualSize, s.SizeOfRawData);
            var endRva = s.VirtualAddress + vsize;
            if (endRva > maxEndRva) maxEndRva = endRva;

            var endRaw = s.PointerToRawData + s.SizeOfRawData;
            if (endRaw > maxEndRaw) maxEndRaw = endRaw;
        }

        var newVirtualAddress = PeImage.Align(maxEndRva, sectionAlignment);
        var rawSize = PeImage.Align((uint)payload.Length, fileAlignment);
        var newPointerToRawData = PeImage.Align(Math.Max(maxEndRaw, (uint)image.Buffer.Length), fileAlignment);

        // 3. Grow the buffer to hold the aligned raw data at the computed offset.
        var newFileSize = newPointerToRawData + rawSize;
        var buffer = image.Buffer;
        if (newFileSize > buffer.Length)
        {
            var grown = new byte[newFileSize];
            Array.Copy(buffer, grown, buffer.Length);
            image.ReplaceBuffer(grown);
        }

        // Copy payload into place.
        Array.Copy(payload, 0, image.Buffer, (int)newPointerToRawData, payload.Length);

        // 4. Write the new section header.
        WriteSectionHeader(image, newHeaderOffset, name, (uint)payload.Length,
            newVirtualAddress, rawSize, newPointerToRawData, characteristics);

        // 5. Bump the section count and SizeOfImage.
        image.SetNumberOfSections((ushort)(sectionCount + 1));
        var newSizeOfImage = PeImage.Align(newVirtualAddress + PeImage.Align((uint)payload.Length, sectionAlignment), sectionAlignment);
        if (newSizeOfImage > image.SizeOfImage)
            image.SizeOfImage = newSizeOfImage;

        return newVirtualAddress;
    }

    private static void WriteSectionHeader(PeImage image, int headerOffset, string name,
        uint virtualSize, uint virtualAddress, uint rawSize, uint pointerToRawData, uint characteristics)
    {
        var buffer = image.Buffer;

        // Name: 8 bytes, zero padded.
        for (var i = 0; i < 8; i++)
            buffer[headerOffset + i] = 0;
        var nameBytes = Encoding.ASCII.GetBytes(name);
        Array.Copy(nameBytes, 0, buffer, headerOffset, Math.Min(8, nameBytes.Length));

        image.WriteUInt32(headerOffset + 0x08, virtualSize);        // VirtualSize
        image.WriteUInt32(headerOffset + 0x0C, virtualAddress);     // VirtualAddress
        image.WriteUInt32(headerOffset + 0x10, rawSize);            // SizeOfRawData
        image.WriteUInt32(headerOffset + 0x14, pointerToRawData);   // PointerToRawData
        image.WriteUInt32(headerOffset + 0x18, 0);                  // PointerToRelocations
        image.WriteUInt32(headerOffset + 0x1C, 0);                  // PointerToLinenumbers
        image.WriteUInt16(headerOffset + 0x20, 0);                  // NumberOfRelocations
        image.WriteUInt16(headerOffset + 0x22, 0);                  // NumberOfLinenumbers
        image.WriteUInt32(headerOffset + 0x24, characteristics);    // Characteristics
    }

    /// <summary>
    /// Predicts the VirtualAddress for a newly appended section before injecting it.
    /// </summary>
    public static uint PredictNewSectionVirtualAddress(PeImage image)
    {
        var sectionAlignment = image.SectionAlignment;
        var sectionCount = image.NumberOfSections;
        uint maxEndRva = 0;

        for (var i = 0; i < sectionCount; i++)
        {
            var s = image.GetSection(i);
            var vsize = Math.Max(s.VirtualSize, s.SizeOfRawData);
            var endRva = s.VirtualAddress + vsize;
            if (endRva > maxEndRva) maxEndRva = endRva;
        }

        return PeImage.Align(maxEndRva, sectionAlignment);
    }
}

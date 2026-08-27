namespace Eclipse_2._0_Recode.Modules;

/// <summary>Lightweight view over one IMAGE_SECTION_HEADER.</summary>
public struct SectionInfo
{
    public int HeaderOffset;
    public string Name;
    public uint VirtualSize;
    public uint VirtualAddress;
    public uint SizeOfRawData;
    public uint PointerToRawData;
    public uint Characteristics;
}

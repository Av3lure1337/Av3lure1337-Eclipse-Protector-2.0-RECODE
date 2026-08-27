namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Import table mutator:
/// - Randomizes the character case of imported DLL names (e.g. "kErNeL32.dLl"), which is 100% valid on Windows but confuses static YARA/signature scanners.
/// - Injects safe entropy into TimeDateStamp and ForwarderChain metadata fields in IMAGE_IMPORT_DESCRIPTOR.
/// - Does not modify DLL path prefixes to preserve 100% runtime compatibility with Windows system DLL lookup.
/// </summary>
public sealed class ImportMutator
{
    private const int DescriptorTimeDateStampOffset = 0x04;
    private const int DescriptorForwarderChainOffset = 0x08;
    private const int DescriptorNameOffset = 0x0C; // RVA of the DLL name
    private const int DescriptorSize = 0x14;

    private readonly Random _random;

    public ImportMutator(Random? random = null)
    {
        _random = random ?? Random.Shared;
    }

    /// <summary>
    /// Applies case-randomization and metadata noise to the PE import table.
    /// </summary>
    public ImportMutationResult Apply(PeImage image)
    {
        var result = new ImportMutationResult();

        var importRva = image.ImportDirectoryRva;
        if (importRva == 0)
        {
            result.HasImportTable = false;
            return result;
        }

        result.HasImportTable = true;

        var descriptorOffset = image.RvaToOffset(importRva);
        if (descriptorOffset < 0)
        {
            result.HasImportTable = false;
            return result;
        }

        // Walk the IMAGE_IMPORT_DESCRIPTOR array until the null terminator
        while (true)
        {
            var nameRva = ReadUInt32(image.Buffer, descriptorOffset + DescriptorNameOffset);
            if (nameRva == 0)
                break;

            var nameOffset = image.RvaToOffset(nameRva);
            if (nameOffset < 0)
            {
                descriptorOffset += DescriptorSize;
                continue;
            }

            var originalName = image.ReadAsciiString(nameOffset);
            if (originalName.Length == 0)
            {
                descriptorOffset += DescriptorSize;
                continue;
            }

            var mutatedName = RandomizeCase(originalName);

            if (!string.Equals(mutatedName, originalName, StringComparison.Ordinal))
            {
                image.WriteAsciiStringZ(nameOffset, mutatedName);
                result.Changes.Add(new ImportNameChange(originalName, mutatedName));
            }

            // Inject noise into descriptor metadata fields (safe for bound-less imports)
            image.WriteUInt32(descriptorOffset + DescriptorTimeDateStampOffset, NextUInt32());
            image.WriteUInt32(descriptorOffset + DescriptorForwarderChainOffset, NextUInt32());

            descriptorOffset += DescriptorSize;
        }

        return result;
    }

    private string RandomizeCase(string value)
    {
        var chars = value.ToCharArray();
        for (var i = 0; i < chars.Length; i++)
        {
            var c = chars[i];
            if (!char.IsLetter(c))
                continue;

            chars[i] = _random.Next(2) == 0
                ? char.ToUpperInvariant(c)
                : char.ToLowerInvariant(c);
        }

        return new string(chars);
    }

    private uint NextUInt32()
    {
        Span<byte> bytes = stackalloc byte[4];
        _random.NextBytes(bytes);
        return (uint)(bytes[0] | (bytes[1] << 8) | (bytes[2] << 16) | (bytes[3] << 24));
    }

    private static uint ReadUInt32(byte[] data, int offset) =>
        (uint)(data[offset] | (data[offset + 1] << 8) | (data[offset + 2] << 16) | (data[offset + 3] << 24));
}

/// <summary>A single imported DLL name change.</summary>
public readonly record struct ImportNameChange(string Original, string Mutated);

/// <summary>Result of <see cref="ImportMutator"/>.</summary>
public sealed class ImportMutationResult
{
    public bool HasImportTable { get; set; }
    public List<ImportNameChange> Changes { get; } = new();
    public List<string> SkippedNames { get; } = new();
}
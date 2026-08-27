namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Result of the Segments / Section Renaming operation.
/// </summary>
public sealed class SegmentsResult
{
    public string TargetSectionName { get; set; } = ".eclipse";
    public int RenamedSectionsCount { get; set; }
}

/// <summary>
/// Manages uniform PE section renaming (Segments):
/// Renames all section headers in the PE Section Table to a user-defined custom name
/// (max 8 ASCII characters, e.g. '.custom' or '.eclipse').
/// </summary>
public sealed class SegmentsMutator
{
    public SegmentsResult Apply(PeImage image, string sectionName = ".eclipse")
    {
        if (string.IsNullOrWhiteSpace(sectionName))
            sectionName = ".eclipse";

        if (!sectionName.StartsWith('.'))
            sectionName = "." + sectionName;

        if (sectionName.Length > 8)
            sectionName = sectionName[..8];

        image.RenameAllSections(sectionName);

        return new SegmentsResult
        {
            TargetSectionName = sectionName,
            RenamedSectionsCount = image.NumberOfSections
        };
    }
}

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "Segments" feature: loads a PE file, creates a
/// backup, applies <see cref="SegmentsMutator"/> and saves the result in place.
/// Kept separate from parsing/renaming so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class SegmentsRunner
{
    private readonly SegmentsMutator _mutator;

    public SegmentsRunner(SegmentsMutator? mutator = null)
    {
        _mutator = mutator ?? new SegmentsMutator();
    }

    public void Run(string filePath, string customSectionName = ".eclipse")
    {
        WriteColoredLine("[Segments] Renaming all sections...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Segments] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Segments] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        var result = _mutator.Apply(image, customSectionName);

        // Back up next to the original before overwriting.
        try
        {
            var backupPath = filePath + ".bak";
            if (!File.Exists(backupPath))
                File.Copy(filePath, backupPath);

            image.Save(filePath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Segments] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Segments] Successfully renamed all {result.RenamedSectionsCount} section(s) to '{result.TargetSectionName}'.", ConsoleColor.Green);
        WriteColoredLine("[Segments] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

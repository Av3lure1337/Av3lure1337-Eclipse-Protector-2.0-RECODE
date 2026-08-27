namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "IAT Mutate" feature: loads a PE file, creates a
/// backup, applies <see cref="ImportMutator"/> and saves the result in place.
/// Kept separate from parsing/mutation so the logic can be reused from a future
/// GUI (IAT tab) without duplication. Not used by the Build pipeline, which
/// uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class ImportMutatorRunner
{
    private readonly ImportMutator _mutator;

    public ImportMutatorRunner(ImportMutator? mutator = null)
    {
        _mutator = mutator ?? new ImportMutator();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[IAT Mutate] Processing import table...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[IAT Mutate] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[IAT Mutate] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        ImportMutationResult result;
        try
        {
            result = _mutator.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[IAT Mutate] Mutation error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (!result.HasImportTable)
        {
            WriteColoredLine("[IAT Mutate] Import table not found - nothing to change.", ConsoleColor.Yellow);
            return;
        }

        if (result.Changes.Count == 0)
        {
            WriteColoredLine("[IAT Mutate] No suitable DLL names found.", ConsoleColor.Yellow);
            return;
        }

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
            WriteColoredLine($"[IAT Mutate] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[IAT Mutate] Mutated DLL names: {result.Changes.Count}", ConsoleColor.Green);
        foreach (var change in result.Changes)
            Console.WriteLine($"    {change.Original}  ->  {change.Mutated}");

        WriteColoredLine("[IAT Mutate] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

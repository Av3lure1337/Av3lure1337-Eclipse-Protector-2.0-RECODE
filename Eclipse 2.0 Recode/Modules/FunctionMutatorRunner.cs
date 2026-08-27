namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "Function Mutate" (nullsub) feature: loads a PE file, creates a
/// backup, applies <see cref="FunctionMutator"/> and saves the result in place.
/// Kept separate from parsing/mutation so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class FunctionMutatorRunner
{
    private readonly FunctionMutator _mutator;

    public FunctionMutatorRunner(FunctionMutator? mutator = null)
    {
        _mutator = mutator ?? new FunctionMutator();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[Function Mutate] Processing executable functions (nullsub conversion)...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Function Mutate] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Function Mutate] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        FunctionMutationResult result;
        try
        {
            result = _mutator.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[Function Mutate] Mutation error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("[Function Mutate] Managed .NET image detected - skipped.", ConsoleColor.Yellow);
            return;
        }

        if (result.TotalMutated == 0)
        {
            WriteColoredLine("[Function Mutate] No suitable functions found to mutate into nullsubs.", ConsoleColor.Yellow);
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
            WriteColoredLine($"[Function Mutate] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Function Mutate] Total functions converted to nullsubs: {result.TotalMutated}", ConsoleColor.Green);
        WriteColoredLine($"    Exports: {result.ExportFunctionsCount}, Reloc targets: {result.RelocationFunctionsCount}, Scanned: {result.ScannedFunctionsCount}", ConsoleColor.DarkGray);

        foreach (var entry in result.Entries.Take(10))
        {
            Console.WriteLine($"    RVA 0x{entry.Rva:X8} [{entry.TargetType}]: {entry.Details} -> nullsub");
        }

        if (result.Entries.Count > 10)
        {
            Console.WriteLine($"    ... and {result.Entries.Count - 10} more function(s)");
        }

        WriteColoredLine("[Function Mutate] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

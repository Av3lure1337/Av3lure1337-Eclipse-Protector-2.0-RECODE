namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "Custom Entry-Point" feature: loads a PE file, creates a
/// backup, applies <see cref="CustomEntryPointMutator"/> and saves the result in place.
/// Kept separate from parsing/injection so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class CustomEntryPointRunner
{
    private readonly CustomEntryPointMutator _mutator;

    public CustomEntryPointRunner(CustomEntryPointMutator? mutator = null)
    {
        _mutator = mutator ?? new CustomEntryPointMutator();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[Custom Entry-Point] Injecting custom entry point stub...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Custom Entry-Point] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Custom Entry-Point] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        CustomEntryPointResult result;
        try
        {
            result = _mutator.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[Custom Entry-Point] Injection error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("[Custom Entry-Point] Managed .NET image detected - skipped.", ConsoleColor.Yellow);
            return;
        }

        if (!result.HasOriginalEntryPoint)
        {
            WriteColoredLine("[Custom Entry-Point] PE image has no entry point (AddressOfEntryPoint is 0) - skipped.", ConsoleColor.Yellow);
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
            WriteColoredLine($"[Custom Entry-Point] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine("[Custom Entry-Point] Successfully injected custom entry point!", ConsoleColor.Green);
        WriteColoredLine($"    Section: {result.SectionName} (Size: {result.SectionSizeBytes} bytes)", ConsoleColor.DarkGray);
        WriteColoredLine($"    Original OEP: 0x{result.OriginalEntryPointRva:X8}", ConsoleColor.DarkGray);
        WriteColoredLine($"    New Entry-Point RVA: 0x{result.NewEntryPointRva:X8}", ConsoleColor.Green);
        WriteColoredLine("[Custom Entry-Point] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

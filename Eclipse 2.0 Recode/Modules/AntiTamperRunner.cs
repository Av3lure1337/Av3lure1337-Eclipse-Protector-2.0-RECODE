namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "Anti-Tamper Check" feature: loads a PE file, creates a
/// backup, applies <see cref="AntiTamperMutator"/> and saves the result in place.
/// Kept separate from parsing/injection so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class AntiTamperRunner
{
    private readonly AntiTamperMutator _mutator;

    public AntiTamperRunner(AntiTamperMutator? mutator = null)
    {
        _mutator = mutator ?? new AntiTamperMutator();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[Anti-Tamper] Injecting runtime integrity protection...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Anti-Tamper] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Anti-Tamper] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        AntiTamperResult result;
        try
        {
            result = _mutator.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[Anti-Tamper] Protection error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("[Anti-Tamper] Managed .NET image detected - skipped.", ConsoleColor.Yellow);
            return;
        }

        if (!result.Success)
        {
            WriteColoredLine("[Anti-Tamper] Failed to locate executable code section - skipped.", ConsoleColor.Yellow);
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
            WriteColoredLine($"[Anti-Tamper] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine("[Anti-Tamper] Integrity protection successfully injected!", ConsoleColor.Green);
        WriteColoredLine($"    Protected Section: {result.TargetSectionName} (RVA: 0x{result.TargetSectionRva:X8}, Size: {result.TargetSectionSize} bytes)", ConsoleColor.DarkGray);
        WriteColoredLine($"    Golden FNV-1a Hash: 0x{result.GoldenHash:X8}", ConsoleColor.DarkGray);
        WriteColoredLine($"    Checker Stub RVA: 0x{result.InjectedStubRva:X8}", ConsoleColor.Green);
        WriteColoredLine("[Anti-Tamper] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

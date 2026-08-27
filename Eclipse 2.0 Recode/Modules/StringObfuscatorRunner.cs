namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "String Obfuscation" feature: loads a PE file, creates a
/// backup, applies <see cref="StringObfuscator"/> and saves the result in place.
/// Kept separate from parsing/obfuscation so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class StringObfuscatorRunner
{
    private readonly StringObfuscator _obfuscator;

    public StringObfuscatorRunner(StringObfuscator? obfuscator = null)
    {
        _obfuscator = obfuscator ?? new StringObfuscator();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[String Obfuscation] Processing strings...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[String Obfuscation] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[String Obfuscation] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        StringObfuscationResult result;
        try
        {
            result = _obfuscator.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[String Obfuscation] Obfuscation error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("[String Obfuscation] Managed .NET image detected - skipped.", ConsoleColor.Yellow);
            return;
        }

        if (result.Changes.Count == 0)
        {
            WriteColoredLine("[String Obfuscation] No safe native strings found to obfuscate.", ConsoleColor.Yellow);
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
            WriteColoredLine($"[String Obfuscation] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[String Obfuscation] Obfuscated strings: {result.Changes.Count} (ASCII: {result.AsciiCount}, Unicode: {result.UnicodeCount})", ConsoleColor.Green);
        foreach (var change in result.Changes.Take(10))
        {
            var orig = change.Original.Replace("\r", "\\r").Replace("\n", "\\n");
            if (orig.Length > 35) orig = orig[..32] + "...";
            var obf = change.Obfuscated.Replace("\r", "\\r").Replace("\n", "\\n");
            if (obf.Length > 35) obf = obf[..32] + "...";
            Console.WriteLine($"    RVA 0x{change.Rva:X8} [{change.EncodingType}]: \"{orig}\"  ->  \"{obf}\"");
        }

        if (result.Changes.Count > 10)
        {
            Console.WriteLine($"    ... and {result.Changes.Count - 10} more string(s)");
        }

        WriteColoredLine("[String Obfuscation] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

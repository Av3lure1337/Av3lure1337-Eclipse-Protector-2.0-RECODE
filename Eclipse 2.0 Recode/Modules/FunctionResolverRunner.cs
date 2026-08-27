namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Standalone runner for the "Function Resolve" feature: loads a PE file, creates a
/// backup, applies <see cref="FunctionResolver"/> and saves the result in place.
/// Kept separate from parsing/resolution so the logic can be reused from a future
/// GUI without duplication. Not used by the Build pipeline, which uses <see cref="BuildEngine"/> instead.
/// </summary>
public sealed class FunctionResolverRunner
{
    private readonly FunctionResolver _resolver;

    public FunctionResolverRunner(FunctionResolver? resolver = null)
    {
        _resolver = resolver ?? new FunctionResolver();
    }

    public void Run(string filePath)
    {
        WriteColoredLine("[Function Resolve] Breaking and wrapping functions with Anti-Debug & Dynamic Resolver...", ConsoleColor.Cyan);

        PeImage image;
        try
        {
            image = PeImage.Load(filePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Function Resolve] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Function Resolve] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        FunctionResolutionResult result;
        try
        {
            result = _resolver.Apply(image);
        }
        catch (Exception ex)
        {
            WriteColoredLine($"[Function Resolve] Resolution error: {ex.Message}", ConsoleColor.Red);
            return;
        }

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("[Function Resolve] Managed .NET image detected - skipped.", ConsoleColor.Yellow);
            return;
        }

        if (result.TotalProtected == 0)
        {
            WriteColoredLine("[Function Resolve] No suitable functions found to wrap with resolver.", ConsoleColor.Yellow);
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
            WriteColoredLine($"[Function Resolve] Failed to save the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Function Resolve] Total functions protected with anti-debug resolver: {result.TotalProtected}", ConsoleColor.Green);
        WriteColoredLine($"    Exports: {result.ExportFunctionsCount}, Reloc targets: {result.RelocationFunctionsCount}, Scanned: {result.ScannedFunctionsCount}", ConsoleColor.DarkGray);

        foreach (var entry in result.Entries.Take(10))
        {
            Console.WriteLine($"    RVA 0x{entry.Rva:X8} [{entry.TargetType}]: {entry.Details} (Encrypted {entry.EncryptedBytesCount} bytes, Key: 0x{entry.CipherKey:X2})");
        }

        if (result.Entries.Count > 10)
        {
            Console.WriteLine($"    ... and {result.Entries.Count - 10} more function(s)");
        }

        WriteColoredLine("[Function Resolve] Done. Backup: <file>.bak", ConsoleColor.Green);
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// The protector's build system: takes the source file, applies every enabled
/// (and implemented) protection feature to an in-memory copy, and saves the
/// result next to the original as "name_protected.exe" / "name_protected.dll".
///
/// The source file itself is never modified.
/// </summary>
public sealed class BuildEngine
{
    private readonly ImportMutator _importMutator;
    private readonly StringObfuscator _stringObfuscator;
    private readonly FunctionMutator _functionMutator;
    private readonly FunctionResolver _functionResolver;
    private readonly CustomEntryPointMutator _customEntryPoint;
    private readonly AntiTamperMutator _antiTamper;

    public BuildEngine(
        ImportMutator? importMutator = null,
        StringObfuscator? stringObfuscator = null,
        FunctionMutator? functionMutator = null,
        FunctionResolver? functionResolver = null,
        CustomEntryPointMutator? customEntryPoint = null,
        AntiTamperMutator? antiTamper = null)
    {
        _importMutator = importMutator ?? new ImportMutator();
        _stringObfuscator = stringObfuscator ?? new StringObfuscator();
        _functionMutator = functionMutator ?? new FunctionMutator();
        _functionResolver = functionResolver ?? new FunctionResolver();
        _customEntryPoint = customEntryPoint ?? new CustomEntryPointMutator();
        _antiTamper = antiTamper ?? new AntiTamperMutator();
    }

    /// <summary>
    /// Runs the build of the protected file.
    /// </summary>
    /// <param name="sourcePath">Path to the source .exe/.dll.</param>
    /// <param name="features">List of protection features (matched by menu name).</param>
    public void Build(string sourcePath, IReadOnlyList<ProtectionFeature> features)
    {
        var enabled = features
            .Where(f => f.IsImplemented && f.IsEnabled)
            .ToList();

        if (enabled.Count == 0)
        {
            WriteColoredLine("[Build] No ready feature is enabled. Enable one (t <number>) and try again.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine("[Build] Building protected file...", ConsoleColor.Cyan);
        WriteColoredLine($"[Build] Enabled features: {string.Join(", ", enabled.Select(f => f.Name))}", ConsoleColor.DarkGray);

        PeImage image;
        try
        {
            image = PeImage.Load(sourcePath);
        }
        catch (Exception ex) when (ex is InvalidDataException or IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Build] Failed to parse the file: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Build] Architecture: {(image.Is64Bit ? "x64 (PE32+)" : "x86 (PE32)")}", ConsoleColor.DarkGray);

        // Apply each enabled feature by name.
        foreach (var feature in enabled)
        {
            try
            {
                ApplyFeature(feature.Name, image);
            }
            catch (Exception ex)
            {
                WriteColoredLine($"[Build] Error in feature '{feature.Name}': {ex.Message}", ConsoleColor.Red);
                return;
            }
        }

        // Strip Authenticode digital signature directory so Windows Loader does not reject modified binary
        image.SetDataDirectory(4, 0, 0);
        image.DllCharacteristics = (ushort)(image.DllCharacteristics & ~0x4080);
        image.CheckSum = 0;

        var segmentsFeature = features.FirstOrDefault(f => f.Name == "Segments" && f.IsEnabled);
        if (segmentsFeature != null)
        {
            var targetSectionName = !string.IsNullOrEmpty(segmentsFeature.CustomParameter)
                ? segmentsFeature.CustomParameter
                : ".eclipse";

            image.RenameAllSections(targetSectionName);
            WriteColoredLine($"[Build] Renamed all {image.NumberOfSections} section(s) to '{targetSectionName}'.", ConsoleColor.DarkGray);
        }

        // Build the output path: name_protected.ext next to the source.
        var outputPath = BuildOutputPath(sourcePath);

        try
        {
            image.Save(outputPath);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            WriteColoredLine($"[Build] Failed to save the result: {ex.Message}", ConsoleColor.Red);
            return;
        }

        WriteColoredLine($"[Build] Done! Protected file: {Path.GetFileName(outputPath)}", ConsoleColor.Green);
    }

    /// <summary>
    /// Applies a specific protection feature to the in-memory PE image.
    /// When adding new ready features, add a branch here.
    /// </summary>
    private void ApplyFeature(string featureName, PeImage image)
    {
        switch (featureName)
        {
            case "String Obfuscation":
                ApplyStringObfuscation(image);
                break;

            case "Function Mutate":
                ApplyFunctionMutate(image);
                break;

            case "Function Resolve":
                ApplyFunctionResolve(image);
                break;

            case "Custom Entry-Point":
                ApplyCustomEntryPoint(image);
                break;

            case "Anti-Tamper Check":
                ApplyAntiTamper(image);
                break;

            case "IAT Mutate":
                var result = _importMutator.Apply(image);
                if (!result.HasImportTable)
                {
                    WriteColoredLine("    [IAT Mutate] Import table not found - skipped.", ConsoleColor.Yellow);
                }
                else if (result.Changes.Count == 0)
                {
                    WriteColoredLine("    [IAT Mutate] No suitable DLL names found.", ConsoleColor.Yellow);
                }
                else
                {
                    WriteColoredLine($"    [IAT Mutate] Mutated DLL names: {result.Changes.Count}", ConsoleColor.Green);
                }
                break;

            default:
                WriteColoredLine($"    [{featureName}] not implemented - skipped.", ConsoleColor.Red);
                break;
        }
    }

    /// <summary>
    /// Builds the "name_protected.ext" path in the same folder as the source.
    /// The extension is preserved (.exe stays .exe, .dll stays .dll).
    /// </summary>
    public static string BuildOutputPath(string sourcePath)
    {
        var directory = Path.GetDirectoryName(sourcePath) ?? string.Empty;
        var nameWithoutExt = Path.GetFileNameWithoutExtension(sourcePath);
        var extension = Path.GetExtension(sourcePath); // includes the dot, e.g. ".exe"

        return Path.Combine(directory, $"{nameWithoutExt}_protected{extension}");
    }

    private void ApplyStringObfuscation(PeImage image)
    {
        var result = _stringObfuscator.Apply(image);

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("    [String Obfuscation] Managed .NET image detected - skipped safely.", ConsoleColor.Yellow);
            return;
        }

        if (result.TotalFound == 0)
        {
            WriteColoredLine("    [String Obfuscation] No safe native strings found.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine($"    [String Obfuscation] Obfuscated {result.Changes.Count} string(s) (ASCII: {result.AsciiCount}, Unicode: {result.UnicodeCount}) with random ASCII bytes.", ConsoleColor.Green);
        foreach (var change in result.Changes.Take(5))
        {
            var orig = change.Original.Replace("\r", "\\r").Replace("\n", "\\n");
            if (orig.Length > 35) orig = orig[..32] + "...";
            var obf = change.Obfuscated.Replace("\r", "\\r").Replace("\n", "\\n");
            if (obf.Length > 35) obf = obf[..32] + "...";
            Console.WriteLine($"      RVA 0x{change.Rva:X8} [{change.EncodingType}]: \"{orig}\" -> \"{obf}\"");
        }

        if (result.Changes.Count > 5)
        {
            Console.WriteLine($"      ... and {result.Changes.Count - 5} more string(s)");
        }
    }

    private void ApplyFunctionMutate(PeImage image)
    {
        var result = _functionMutator.Apply(image);

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("    [Function Mutate] Managed .NET image detected - skipped safely.", ConsoleColor.Yellow);
            return;
        }

        if (result.TotalMutated == 0)
        {
            WriteColoredLine("    [Function Mutate] No suitable functions found to mutate into nullsubs.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine($"    [Function Mutate] Converted {result.TotalMutated} function(s) into nullsub stubs.", ConsoleColor.Green);
        WriteColoredLine($"      Exports: {result.ExportFunctionsCount}, Reloc targets: {result.RelocationFunctionsCount}, Scanned: {result.ScannedFunctionsCount}", ConsoleColor.DarkGray);

        foreach (var entry in result.Entries.Take(5))
        {
            Console.WriteLine($"      RVA 0x{entry.Rva:X8} [{entry.TargetType}]: {entry.Details} -> nullsub");
        }

        if (result.Entries.Count > 5)
        {
            Console.WriteLine($"      ... and {result.Entries.Count - 5} more function(s)");
        }
    }

    private void ApplyFunctionResolve(PeImage image)
    {
        var result = _functionResolver.Apply(image);

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("    [Function Resolve] Managed .NET image detected - skipped safely.", ConsoleColor.Yellow);
            return;
        }

        if (result.TotalProtected == 0)
        {
            WriteColoredLine("    [Function Resolve] No suitable functions found to wrap with resolver.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine($"    [Function Resolve] Protected {result.TotalProtected} function(s) with Anti-Debug & Dynamic Resolver.", ConsoleColor.Green);
        WriteColoredLine($"      Exports: {result.ExportFunctionsCount}, Reloc targets: {result.RelocationFunctionsCount}, Scanned: {result.ScannedFunctionsCount}", ConsoleColor.DarkGray);

        foreach (var entry in result.Entries.Take(5))
        {
            Console.WriteLine($"      RVA 0x{entry.Rva:X8} [{entry.TargetType}]: {entry.Details} (Encrypted {entry.EncryptedBytesCount} bytes, Key: 0x{entry.CipherKey:X2})");
        }

        if (result.Entries.Count > 5)
        {
            Console.WriteLine($"      ... and {result.Entries.Count - 5} more function(s)");
        }
    }

    private void ApplyCustomEntryPoint(PeImage image)
    {
        var result = _customEntryPoint.Apply(image);

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("    [Custom Entry-Point] Managed .NET image detected - skipped safely.", ConsoleColor.Yellow);
            return;
        }

        if (!result.HasOriginalEntryPoint)
        {
            WriteColoredLine("    [Custom Entry-Point] Target has no entry point (AddressOfEntryPoint is 0) - skipped.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine($"    [Custom Entry-Point] Injected loader section '{result.SectionName}' ({result.SectionSizeBytes} bytes).", ConsoleColor.Green);
        Console.WriteLine($"      Original OEP RVA: 0x{result.OriginalEntryPointRva:X8} -> New Entry-Point RVA: 0x{result.NewEntryPointRva:X8}");
    }

    private void ApplyAntiTamper(PeImage image)
    {
        var result = _antiTamper.Apply(image);

        if (result.IsManagedAssembly)
        {
            WriteColoredLine("    [Anti-Tamper] Managed .NET image detected - skipped safely.", ConsoleColor.Yellow);
            return;
        }

        if (!result.Success)
        {
            WriteColoredLine("    [Anti-Tamper] Target has no executable code section - skipped.", ConsoleColor.Yellow);
            return;
        }

        WriteColoredLine($"    [Anti-Tamper] Injected integrity verification section '{result.TargetSectionName}'.", ConsoleColor.Green);
        Console.WriteLine($"      Section RVA: 0x{result.TargetSectionRva:X8}, Size: {result.TargetSectionSize} bytes, Golden FNV-1a Hash: 0x{result.GoldenHash:X8}");
        Console.WriteLine($"      Checker Stub RVA: 0x{result.InjectedStubRva:X8}");
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

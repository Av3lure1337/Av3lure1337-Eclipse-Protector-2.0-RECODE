using Eclipse_2._0_Recode.Modules;

namespace Eclipse_2._0_Recode;

internal static class Program
{
    private const int MessageDelayMs = 2000;

    // Protection features. isImplemented: true means ready (shown white and can be enabled).
    private static readonly ProtectionFeature[] Functions =
    {
        new("IAT Mutate", isImplemented: true),
        new("String Obfuscation", isImplemented: true),
        new("Function Resolve", isImplemented: true),
        new("Custom Entry-Point", isImplemented: true),
        new("Anti-Tamper Check", isImplemented: true),
        new("Segments", isImplemented: true)
    };

    private static readonly BuildEngine Builder = new();

    private static void Main(string[] args)
    {
        Console.Title = "Eclipse-Protector V2";

        if (args.Length > 0 && args[0] == "--test")
        {
            TestRunner.RunTests();
            return;
        }

        if (args.Length == 0)
        {
            WriteColoredLine("Error: drag and drop a .exe or .dll file onto the protector executable.", ConsoleColor.Red);
            Thread.Sleep(MessageDelayMs);
            return;
        }

        var protectedFilePath = args[0];

        if (!File.Exists(protectedFilePath))
        {
            WriteColoredLine("Error: the specified file was not found.", ConsoleColor.Red);
            Thread.Sleep(MessageDelayMs);
            return;
        }

        var protectedFileExtension = Path.GetExtension(protectedFilePath);

        if (!string.Equals(protectedFileExtension, ".exe", StringComparison.OrdinalIgnoreCase) &&
            !string.Equals(protectedFileExtension, ".dll", StringComparison.OrdinalIgnoreCase))
        {
            WriteColoredLine("Error: only .exe and .dll files can be protected.", ConsoleColor.Red);
            Thread.Sleep(MessageDelayMs);
            return;
        }

        var protectedFileName = Path.GetFileName(protectedFilePath);

        while (true)
        {
            PrintMenu(protectedFileName);
            Console.WriteLine();
            Console.Write("Select option: ");
            var input = Console.ReadLine()?.Trim();

            if (string.IsNullOrEmpty(input))
                continue;

            if (string.Equals(input, "0", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(input, "exit", StringComparison.OrdinalIgnoreCase))
            {
                Console.WriteLine("Goodbye.");
                return;
            }

            var buildOptionNumber = (Functions.Length + 1).ToString();
            if (string.Equals(input, buildOptionNumber, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(input, "b", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(input, "build", StringComparison.OrdinalIgnoreCase))
            {
                Builder.Build(protectedFilePath, Functions);
                Console.WriteLine();
                Console.WriteLine("Press any key to return to the menu...");
                Console.ReadKey(intercept: true);
                continue;
            }

            // Toggle: "t <number>" enables/disables a ready feature.
            if (input.StartsWith("t", StringComparison.OrdinalIgnoreCase))
            {
                var numberPart = input[1..].Trim();
                if (int.TryParse(numberPart, out var toggleIndex) &&
                    toggleIndex >= 1 && toggleIndex <= Functions.Length)
                {
                    ToggleFeature(toggleIndex - 1);
                    continue;
                }

                WriteColoredLine($"Usage: t <function number>, e.g. 't 2' to enable/disable {Functions[1].Name}.", ConsoleColor.Yellow);
                Thread.Sleep(MessageDelayMs);
                continue;
            }

            if (int.TryParse(input, out var selectedFunction) &&
                selectedFunction >= 1 &&
                selectedFunction <= Functions.Length)
            {
                var feature = Functions[selectedFunction - 1];

                if (!feature.IsImplemented)
                {
                    var msg = feature.DefaultColor.HasValue
                        ? $"{feature.Name}: temporarily disabled."
                        : $"{feature.Name}: not implemented yet.";
                    var clr = feature.DefaultColor ?? ConsoleColor.Red;
                    WriteColoredLine(msg, clr);
                    Thread.Sleep(MessageDelayMs);
                    continue;
                }

                // Selecting a ready feature toggles its state (on/off).
                ToggleFeature(selectedFunction - 1);
                continue;
            }

            Console.WriteLine($"Unknown option. Enter 1-{Functions.Length} to toggle a function, {buildOptionNumber}/build to build, or 0/exit to quit.");
            Thread.Sleep(MessageDelayMs);
        }
    }

    private static void ToggleFeature(int index)
    {
        var feature = Functions[index];
        if (!feature.IsImplemented)
        {
            var msg = feature.DefaultColor.HasValue
                ? $"{feature.Name}: temporarily disabled - cannot enable."
                : $"{feature.Name}: not implemented yet - cannot enable.";
            var clr = feature.DefaultColor ?? ConsoleColor.Red;
            WriteColoredLine(msg, clr);
            Thread.Sleep(MessageDelayMs);
            return;
        }

        // Custom handling for Segments: prompts for section name on enable, disables on second click
        if (feature.Name == "Segments")
        {
            if (!feature.IsEnabled)
            {
                Console.WriteLine();
                Console.Write("Enter custom section name for all sections (max 8 chars, e.g. .custom): ");
                var sectionName = Console.ReadLine()?.Trim();
                if (string.IsNullOrEmpty(sectionName))
                {
                    sectionName = ".eclipse";
                }

                if (!sectionName.StartsWith('.'))
                {
                    sectionName = "." + sectionName;
                }

                if (sectionName.Length > 8)
                {
                    sectionName = sectionName[..8];
                }

                feature.CustomParameter = sectionName;
                feature.IsEnabled = true;
                WriteColoredLine($"Segments: enabled with custom name '{sectionName}'.", ConsoleColor.Green);
                Thread.Sleep(800);
                return;
            }
            else
            {
                feature.IsEnabled = false;
                feature.CustomParameter = null;
                WriteColoredLine("Segments: disabled (default '.eclipse' will be used).", ConsoleColor.Gray);
                Thread.Sleep(800);
                return;
            }
        }

        feature.IsEnabled = !feature.IsEnabled;
        var state = feature.IsEnabled ? "enabled" : "disabled";
        var color = feature.IsEnabled ? ConsoleColor.Green : ConsoleColor.Gray;
        WriteColoredLine($"{feature.Name}: {state}.", color);
        Thread.Sleep(800);
    }

    private static void PrintMenu(string protectedFileName)
    {
        Console.Clear();
        Console.WriteLine("========================================");
        Console.WriteLine("        Eclipse-Protector V2");
        Console.WriteLine("========================================");
        Console.WriteLine();
        Console.WriteLine($"Target file: {protectedFileName}");
        Console.WriteLine();
        Console.WriteLine("Functions:");

        for (var i = 0; i < Functions.Length; i++)
        {
            var feature = Functions[i];

            // Color: enabled -> green; ready but disabled -> default color (or white);
            // not implemented -> default color or red.
            ConsoleColor color;
            if (!feature.IsImplemented)
                color = feature.DefaultColor ?? ConsoleColor.Red;
            else if (feature.IsEnabled)
                color = ConsoleColor.Green;
            else
                color = feature.DefaultColor ?? ConsoleColor.White;

            var marker = feature.IsEnabled ? "[x]" : "[ ]";
            var displayName = feature.Name;
            if (feature.Name == "Segments" && feature.IsEnabled && !string.IsNullOrEmpty(feature.CustomParameter))
            {
                displayName = $"{feature.Name} ('{feature.CustomParameter}')";
            }

            WriteColoredLine($"  {i + 1}. {marker} {displayName}", color);
        }

        WriteColoredLine($"  {Functions.Length + 1}. Build", ConsoleColor.Green);
        WriteColoredLine("  0. Exit", ConsoleColor.Gray);

        Console.WriteLine();
        Console.WriteLine($"Tip: enter 1-{Functions.Length} (or 't <number>') to enable/disable a function, {Functions.Length + 1} to build.");
    }

    private static void WriteColoredLine(string message, ConsoleColor color)
    {
        var previousColor = Console.ForegroundColor;
        Console.ForegroundColor = color;
        Console.WriteLine(message);
        Console.ForegroundColor = previousColor;
    }
}

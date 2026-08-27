namespace Eclipse_2._0_Recode.Modules;

/// <summary>
/// Describes one protection feature in the protector menu: its name, whether it
/// is implemented, and its current state (enabled/disabled by the user for the
/// Build step).
/// </summary>
public sealed class ProtectionFeature
{
    public ProtectionFeature(string name, bool isImplemented, ConsoleColor? defaultColor = null)
    {
        Name = name;
        IsImplemented = isImplemented;
        DefaultColor = defaultColor;
    }

    /// <summary>Display name of the feature.</summary>
    public string Name { get; }

    /// <summary>Whether the feature is implemented. Ready ones are shown white in the menu.</summary>
    public bool IsImplemented { get; }

    /// <summary>
    /// Whether the feature is enabled for the Build step. Only implemented
    /// features can be toggled.
    /// </summary>
    public bool IsEnabled { get; set; }

    /// <summary>Optional custom display color when not enabled.</summary>
    public ConsoleColor? DefaultColor { get; }

    /// <summary>Optional custom string parameter (e.g. custom section name for Segments).</summary>
    public string? CustomParameter { get; set; }
}

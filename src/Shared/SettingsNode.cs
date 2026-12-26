using System.Globalization;
using Microsoft.Extensions.Configuration;

namespace Levante.Keyshift.Settings;

/// <summary>
/// Expected shape of a configuration section. The binder skips what it does not understand and leaves the default: for example,
/// <c>"Tenants": "List"</c> would open a policy to every tenant. So the section is checked before binding.
/// </summary>
/// <remarks>Compiled into each package that reads settings. Errors contain the path of a setting but never its value.</remarks>
internal sealed class SettingsNode
{
    private readonly Func<string, bool>? _canRead;
    private readonly Dictionary<string, SettingsNode>? _members;
    private readonly SettingsNode? _item;

    private SettingsNode(Func<string, bool>? canRead, Dictionary<string, SettingsNode>? members, SettingsNode? item) =>
        (_canRead, _members, _item) = (canRead, members, item);

    /// <summary>Text. The only value that may be empty: the options validation decides whether it may.</summary>
    public static SettingsNode Text { get; } = Value(static _ => true);

    public static SettingsNode Integer { get; } =
        Value(static x => int.TryParse(x, NumberStyles.Integer, CultureInfo.InvariantCulture, out _));

    public static SettingsNode Boolean { get; } = Value(static x => bool.TryParse(x, out _));

    public static SettingsNode Duration { get; } = Value(static x => TimeSpan.TryParse(x, CultureInfo.InvariantCulture, out _));

    public static SettingsNode Identifier { get; } = Value(static x => Guid.TryParse(x, out _));

    /// <summary>Names of the members, for a test that compares them with the options class.</summary>
    internal IReadOnlyDictionary<string, SettingsNode>? Members => _members;

    internal SettingsNode? Item => _item;

    public static SettingsNode Choice<TEnum>()
        where TEnum : struct, Enum => Value(static x => Enum.TryParse<TEnum>(x, ignoreCase: true, out _));

    public static SettingsNode Section(Dictionary<string, SettingsNode> members) =>
        new(null, new Dictionary<string, SettingsNode>(members, StringComparer.OrdinalIgnoreCase), null);

    /// <summary>List, or a dictionary with any names.</summary>
    public static SettingsNode Many(SettingsNode item) => new(null, null, item);

    /// <summary>Checks a section.</summary>
    /// <returns>Errors, one for each wrong setting.</returns>
    public List<string> Check(IConfiguration configuration, string code)
    {
        var errors = new List<string>();
        Check(configuration, path: "", (path, reason) => errors.Add($"{code}: {(path.Length == 0 ? "the section" : path)} {reason}."));
        return errors;
    }

    private static SettingsNode Value(Func<string, bool> canRead) => new(canRead, null, null);

    private void Check(IConfiguration configuration, string path, Action<string, string> fail)
    {
        var value = (configuration as IConfigurationSection)?.Value;
        if (_canRead is not null)
        {
            if (configuration.GetChildren().Any())
            {
                fail(path, "must be a single value");
            }
            else if (this != Text && (string.IsNullOrEmpty(value) || !_canRead(value)))
            {
                fail(path, "is empty or has an unreadable value");
            }

            return;
        }

        // An empty JSON array is an empty string.
        if (value is not null && !(value.Length == 0 && _item is not null))
        {
            fail(path, "must be a section, not a value");
            return;
        }

        foreach (var child in configuration.GetChildren())
        {
            var childPath = path.Length == 0 ? child.Key : ConfigurationPath.Combine(path, child.Key);
            if ((_item ?? _members!.GetValueOrDefault(child.Key)) is { } node)
            {
                node.Check(child, childPath, fail);
            }
            else
            {
                fail(childPath, "is an unknown setting");
            }
        }
    }
}

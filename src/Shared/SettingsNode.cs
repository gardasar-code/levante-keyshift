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
    private readonly bool _mayBeEmpty;
    private readonly string? _required;

    private SettingsNode(
        Func<string, bool>? canRead = null,
        Dictionary<string, SettingsNode>? members = null,
        SettingsNode? item = null,
        bool mayBeEmpty = false,
        string? required = null) =>
        (_canRead, _members, _item, _mayBeEmpty, _required) = (canRead, members, item, mayBeEmpty, required);

    /// <summary>Text. It may be empty: the options validation decides whether that is an error.</summary>
    public static SettingsNode Text { get; } = new(static _ => true, mayBeEmpty: true);

    /// <summary>Address. The binder would put an unreadable one, with any credentials in it, into its exception.</summary>
    public static SettingsNode Address { get; } =
        new(static x => Uri.TryCreate(x, UriKind.RelativeOrAbsolute, out _), mayBeEmpty: true);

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

    /// <param name="members">Allowed names.</param>
    /// <param name="required">Name that must be present: without it the section would mean a permissive default.</param>
    public static SettingsNode Section(Dictionary<string, SettingsNode> members, string? required = null) =>
        new(members: new Dictionary<string, SettingsNode>(members, StringComparer.OrdinalIgnoreCase), required: required);

    /// <summary>List, or a dictionary with any names.</summary>
    public static SettingsNode Many(SettingsNode item) => new(item: item);

    /// <summary>Copies a section and checks the copy.</summary>
    /// <param name="configuration">Section.</param>
    /// <param name="code">Code of the errors.</param>
    /// <param name="errors">Errors, one for each wrong setting.</param>
    /// <returns>The copy to bind. A reload between the check and the binding does not change it.</returns>
    public IConfiguration Read(IConfiguration configuration, string code, out List<string> errors)
    {
        const string root = "root";
        var values = configuration.AsEnumerable(makePathsRelative: true)
            .Select(static x => KeyValuePair.Create(ConfigurationPath.Combine(root, x.Key), x.Value))
            .Append(KeyValuePair.Create(root, (configuration as IConfigurationSection)?.Value));
        var copy = new ConfigurationBuilder().AddInMemoryCollection(values).Build().GetSection(root);
        errors = Check(copy, code);
        return copy;
    }

    private static SettingsNode Value(Func<string, bool> canRead) => new(canRead);

    private List<string> Check(IConfiguration configuration, string code)
    {
        var errors = new List<string>();
        Check(configuration, path: "", (path, reason) => errors.Add($"{code}: {(path.Length == 0 ? "the section" : path)} {reason}."));
        return errors;
    }

    private void Check(IConfiguration configuration, string path, Action<string, string> fail)
    {
        var value = (configuration as IConfigurationSection)?.Value;
        if (_canRead is not null)
        {
            if (configuration.GetChildren().Any())
            {
                fail(path, "must be a single value");
            }
            else if (string.IsNullOrEmpty(value) ? !_mayBeEmpty : !_canRead(value))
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

        IConfigurationSection[] children = [.. configuration.GetChildren()];
        if (_members is not null && path.Length > 0 && children.Length == 0)
        {
            fail(path, "is empty");
            return;
        }

        if (_required is not null && !children.Any(x => string.Equals(x.Key, _required, StringComparison.OrdinalIgnoreCase)))
        {
            fail(path, $"has no {_required}");
        }

        foreach (var child in children)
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

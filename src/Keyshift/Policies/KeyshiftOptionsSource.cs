using Levante.Keyshift.Settings;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Options;
using Microsoft.Extensions.Primitives;

namespace Levante.Keyshift.Policies;

/// <summary>
/// Options source. Replaces <c>IOptionsMonitor</c>: on an invalid update it throws an exception on the configuration
/// reload thread and loses the previous value.
/// </summary>
internal sealed class KeyshiftOptionsSource(IConfiguration? section, Action<KeyshiftOptions>? configure)
{
    internal static SettingsNode Schema { get; } = CreateSchema();

    /// <exception cref="OptionsValidationException">The section has an unknown name or a wrong value.</exception>
    public KeyshiftOptions Load()
    {
        var options = new KeyshiftOptions();
        // No ?. operator: the binding source generator (AOT) does not intercept a conditional call.
        if (section is not null)
        {
            var settings = Schema.Read(section, "LKS5217", out var errors);
            if (errors.Count > 0)
            {
                throw new OptionsValidationException(nameof(KeyshiftOptions), typeof(KeyshiftOptions), errors);
            }

            settings.Bind(options);
        }

        configure?.Invoke(options);
        return options;
    }

    public IDisposable? OnChange(Action reload) =>
        section is null ? null : ChangeToken.OnChange(section.GetReloadToken, reload);

    private static SettingsNode CreateSchema()
    {
        var route = SettingsNode.Section(new()
        {
            [nameof(RouteOptions.ProviderId)] = SettingsNode.Text,
            [nameof(RouteOptions.KeyId)] = SettingsNode.Text,
            [nameof(RouteOptions.AlgorithmId)] = SettingsNode.Integer,
        });
        return SettingsNode.Section(new()
        {
            [nameof(KeyshiftOptions.Providers)] = SettingsNode.Many(SettingsNode.Section(new()
            {
                [nameof(ProviderModeOptions.Mode)] = SettingsNode.Choice<ProviderMode>(),
            })),
            [nameof(KeyshiftOptions.Policies)] = SettingsNode.Many(SettingsNode.Section(new()
            {
                [nameof(PolicyOptions.Purpose)] = SettingsNode.Text,
                [nameof(PolicyOptions.MaxPlaintextSize)] = SettingsNode.Integer,
                [nameof(PolicyOptions.Write)] = route,
                [nameof(PolicyOptions.Read)] = SettingsNode.Many(route),
                [nameof(PolicyOptions.Indexes)] = SettingsNode.Many(SettingsNode.Section(new()
                {
                    [nameof(SearchIndexOptions.Name)] = SettingsNode.Text,
                    [nameof(SearchIndexOptions.ProviderId)] = SettingsNode.Text,
                    [nameof(SearchIndexOptions.KeyId)] = SettingsNode.Text,
                })),
                [nameof(PolicyOptions.Tenants)] = SettingsNode.Section(new()
                {
                    [nameof(TenantOptions.Mode)] = SettingsNode.Choice<TenantMode>(),
                    [nameof(TenantOptions.Allowed)] = SettingsNode.Many(SettingsNode.Identifier),
                }, required: nameof(TenantOptions.Mode)),
            })),
        });
    }
}

using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace Levante.Keyshift.Policies;

/// <summary>
/// Options source. Replaces <c>IOptionsMonitor</c>: on an invalid update it throws an exception on the configuration
/// reload thread and loses the previous value.
/// </summary>
internal sealed class KeyshiftOptionsSource(IConfiguration? section, Action<KeyshiftOptions>? configure)
{
    public KeyshiftOptions Load()
    {
        var options = new KeyshiftOptions();
        // No ?. operator: the binding source generator (AOT) does not intercept a conditional call.
        if (section is not null)
        {
            // A misspelled name must not leave a default in effect: for Tenants it means every tenant.
            section.Bind(options, static x => x.ErrorOnUnknownConfiguration = true);
        }

        configure?.Invoke(options);
        return options;
    }

    public IDisposable? OnChange(Action reload) =>
        section is null ? null : ChangeToken.OnChange(section.GetReloadToken, reload);
}

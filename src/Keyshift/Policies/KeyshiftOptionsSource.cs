using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.Primitives;

namespace Levante.Keyshift.Policies;

/// <summary>
/// Источник настроек. Заменяет <c>IOptionsMonitor</c>: тот при невалидном обновлении бросает исключение в потоке
/// перезагрузки конфигурации и теряет предыдущее значение.
/// </summary>
internal sealed class KeyshiftOptionsSource(IConfiguration? section, Action<KeyshiftOptions>? configure)
{
    public KeyshiftOptions Load()
    {
        var options = new KeyshiftOptions();
        // Без оператора ?. — генератор привязки (AOT) не перехватывает условный вызов.
        if (section is not null)
        {
            section.Bind(options);
        }

        configure?.Invoke(options);
        return options;
    }

    public IDisposable? OnChange(Action reload) =>
        section is null ? null : ChangeToken.OnChange(section.GetReloadToken, reload);
}

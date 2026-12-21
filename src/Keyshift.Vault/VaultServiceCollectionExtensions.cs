using System.Diagnostics.Metrics;
using Levante.Keyshift;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;

namespace Microsoft.Extensions.DependencyInjection;

/// <summary>Регистрация адаптера Transit.</summary>
public static class KeyshiftVaultServiceCollectionExtensions
{
    /// <summary>Добавляет провайдер Transit. Вызывается по одному разу на каждый сервер.</summary>
    /// <param name="services">Коллекция служб.</param>
    /// <param name="providerId">Логическое имя, на которое ссылаются политики.</param>
    /// <param name="configure">Настройка подключения.</param>
    /// <returns>Та же коллекция.</returns>
    /// <remarks>Настройки проверяются при старте хоста вместе с политиками.</remarks>
    public static IServiceCollection AddKeyshiftVaultTransit(
        this IServiceCollection services, string providerId, Action<VaultTransitOptions> configure)
    {
        ArgumentNullException.ThrowIfNull(services);
        ArgumentException.ThrowIfNullOrEmpty(providerId);
        ArgumentNullException.ThrowIfNull(configure);

        // У каждого провайдера собственный HTTP-клиент: токены, заголовки и доверие TLS не могут смешаться.
        return services.AddSingleton<IKeyWrappingProvider>(provider =>
        {
            var options = new VaultTransitOptions();
            configure(options);
            return new VaultTransitProvider(
                providerId,
                options,
                provider.GetService<IMeterFactory>(),
                provider.GetService<TimeProvider>() ?? TimeProvider.System);
        });
    }

    /// <summary>Добавляет провайдер Transit с настройками из конфигурации.</summary>
    /// <param name="services">Коллекция служб.</param>
    /// <param name="providerId">Логическое имя, на которое ссылаются политики.</param>
    /// <param name="configuration">Секция с настройками <see cref="VaultTransitOptions"/>.</param>
    /// <returns>Та же коллекция.</returns>
    public static IServiceCollection AddKeyshiftVaultTransit(
        this IServiceCollection services, string providerId, IConfiguration configuration)
    {
        ArgumentNullException.ThrowIfNull(configuration);
        return services.AddKeyshiftVaultTransit(providerId, options => configuration.Bind(options));
    }
}

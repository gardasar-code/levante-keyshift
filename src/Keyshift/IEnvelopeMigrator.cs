namespace Levante.Keyshift;

/// <summary>Переводит один контейнер на текущий маршрут записи.</summary>
/// <remarks>
/// Сохранение результата остаётся за приложением: записывайте его условно по ревизии (CAS), а при конфликте
/// перечитывайте запись. До успешного сохранения прежний контейнер остаётся читаемым.
/// </remarks>
public interface IEnvelopeMigrator
{
    /// <summary>Мигрирует контейнер.</summary>
    /// <param name="envelope">Контейнер с разрешённым маршрутом чтения.</param>
    /// <param name="context">Контекст записи.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Действие и итоговый контейнер.</returns>
    /// <exception cref="KeyshiftException">Контейнер не прошёл проверку, маршрут запрещён или KMS отказал.</exception>
    Task<MigrationResult> MigrateAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);
}

/// <summary>Результат миграции.</summary>
/// <param name="Action">Что было сделано.</param>
/// <param name="Envelope">
/// Итоговый контейнер. Для <see cref="MigrationAction.Unchanged"/> это та же память, запись в хранилище не нужна.
/// </param>
public readonly record struct MigrationResult(MigrationAction Action, ReadOnlyMemory<byte> Envelope);

/// <summary>Действие миграции.</summary>
public enum MigrationAction
{
    /// <summary>Контейнер уже соответствует политике. Байты не изменились.</summary>
    Unchanged = 0,

    /// <summary>Заменены только маршрут и обёртка. Шифротекст, nonce и тег прежние.</summary>
    Rewrapped = 1,

    /// <summary>
    /// Данные перешифрованы новым ключом. Нужен при смене алгоритма данных. V1 знает один алгоритм и это значение
    /// пока не возвращает.
    /// </summary>
    Reencrypted = 2,
}

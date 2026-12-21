using System.Buffers;

namespace Levante.Keyshift;

/// <summary>Шифрует данные свежим ключом и защищает этот ключ в KMS, выбранном политикой.</summary>
/// <remarks>Экземпляр потокобезопасен. Каждая операция выполняет один вызов KMS.</remarks>
public interface IEnvelopeEncryptor
{
    /// <summary>Шифрует данные и возвращает новый контейнер.</summary>
    /// <param name="plaintext">Данные. Не должны меняться до завершения операции.</param>
    /// <param name="context">Доверенный контекст.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Непрозрачный контейнер для хранения.</returns>
    /// <exception cref="KeyshiftException">Операция отклонена политикой или KMS.</exception>
    Task<byte[]> EncryptAsync(
        ReadOnlyMemory<byte> plaintext, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>Шифрует данные прямо в буфер вызывающего кода.</summary>
    /// <param name="plaintext">Данные. Не должны меняться до завершения операции.</param>
    /// <param name="context">Доверенный контекст.</param>
    /// <param name="destination">Приёмник. При отказе в него ничего не записывается.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Число записанных байт.</returns>
    /// <exception cref="KeyshiftException">Операция отклонена политикой или KMS.</exception>
    Task<int> EncryptAsync(
        ReadOnlyMemory<byte> plaintext,
        EncryptionContext context,
        IBufferWriter<byte> destination,
        CancellationToken cancellationToken = default);

    /// <summary>Проверяет и расшифровывает контейнер.</summary>
    /// <param name="envelope">Контейнер.</param>
    /// <param name="context">Тот же контекст, что при записи.</param>
    /// <param name="cancellationToken">Отмена.</param>
    /// <returns>Данные. Вызывающий код обязан освободить буфер.</returns>
    /// <exception cref="KeyshiftException">Контейнер, контекст или маршрут не прошли проверку либо KMS отказал.</exception>
    Task<SensitiveBuffer> DecryptAsync(
        ReadOnlyMemory<byte> envelope, EncryptionContext context, CancellationToken cancellationToken = default);

    /// <summary>Возвращает верхнюю границу размера контейнера для любых маршрута и обёртки.</summary>
    /// <param name="plaintextLength">Длина данных, от 0 до <see cref="EnvelopeFormat.MaxPlaintextSize"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">Длина вне допустимых границ.</exception>
    int GetMaxEnvelopeSize(int plaintextLength);
}

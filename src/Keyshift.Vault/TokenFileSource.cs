using System.Security.Cryptography;

namespace Levante.Keyshift.Vault;

/// <summary>
/// Токен из файла Vault Agent. Время изменения проверяется раз в интервал, содержимое сравнивается по хешу.
/// <see cref="FileSystemWatcher"/> не используется: замену символической ссылки в Kubernetes он пропускает.
/// </summary>
internal sealed class TokenFileSource(string path, TimeSpan refreshInterval, TimeProvider timeProvider)
{
    private const int MaxTokenFileSize = 16 * 1024;

    private readonly Lock _gate = new();
    private State? _state;

    /// <summary>Возвращает текущий токен.</summary>
    /// <exception cref="KeyProviderException">Файл недоступен или пуст, а прежнего токена нет.</exception>
    public string GetToken()
    {
        var state = Volatile.Read(ref _state);
        if (state is not null && timeProvider.GetElapsedTime(state.CheckedAt) < refreshInterval)
        {
            return state.Token;
        }

        lock (_gate)
        {
            state = _state;
            if (state is not null && timeProvider.GetElapsedTime(state.CheckedAt) < refreshInterval)
            {
                return state.Token;
            }

            try
            {
                return Load(state, isForced: false).Token;
            }
            catch (KeyProviderException) when (state is not null)
            {
                // Файл может быть недоступен в момент замены. Прежний токен остаётся рабочим до отказа сервера.
                Volatile.Write(ref _state, state with { CheckedAt = timeProvider.GetTimestamp() });
                return state.Token;
            }
        }
    }

    /// <summary>Перечитывает файл после ответа 403.</summary>
    /// <param name="rejectedToken">Токен, который отклонил сервер.</param>
    /// <returns><see langword="true"/>, если теперь доступен другой токен.</returns>
    public bool TryRefresh(string rejectedToken)
    {
        lock (_gate)
        {
            try
            {
                return !string.Equals(Load(_state, isForced: true).Token, rejectedToken, StringComparison.Ordinal);
            }
            catch (KeyProviderException)
            {
                return false;
            }
        }
    }

    private State Load(State? previous, bool isForced)
    {
        try
        {
            var modifiedAt = File.GetLastWriteTimeUtc(ResolvePath());
            var checkedAt = timeProvider.GetTimestamp();
            if (!isForced && previous is not null && previous.ModifiedAt == modifiedAt)
            {
                return Save(previous with { CheckedAt = checkedAt });
            }

            using var stream = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete);
            var buffer = new byte[MaxTokenFileSize];
            var length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            var content = buffer.AsSpan(0, length).Trim(" \t\r\n"u8);
            try
            {
                var hash = SHA256.HashData(content);
                if (previous is not null && hash.AsSpan().SequenceEqual(previous.Hash))
                {
                    return Save(previous with { CheckedAt = checkedAt, ModifiedAt = modifiedAt });
                }

                // Допустимы только видимые символы ASCII: иначе значение могло бы внедрить заголовок HTTP.
                if (content.IsEmpty || length == MaxTokenFileSize || content.ContainsAnyExceptInRange((byte)'!', (byte)'~'))
                {
                    throw Unavailable(null);
                }

                return Save(new State(System.Text.Encoding.ASCII.GetString(content), hash, modifiedAt, checkedAt));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(buffer);
            }
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw Unavailable(exception);
        }
    }

    /// <summary>Время изменения самой ссылки не меняется, поэтому берётся конечный файл.</summary>
    private string ResolvePath() => File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;

    private State Save(State state)
    {
        Volatile.Write(ref _state, state);
        return state;
    }

    private static KeyProviderException Unavailable(Exception? exception) => new(
        KeyshiftErrorCode.ProviderUnavailable, "файл токена недоступен или некорректен.", isTransient: true, exception);

    private sealed record State(string Token, byte[] Hash, DateTime ModifiedAt, long CheckedAt)
    {
        public override string ToString() => nameof(TokenFileSource);
    }
}

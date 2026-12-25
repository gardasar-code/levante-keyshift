using System.Security.Cryptography;

namespace Levante.Keyshift.Vault;

/// <summary>
/// Token from a Vault Agent file. The modification time is checked once per interval, contents are compared by hash.
/// <see cref="FileSystemWatcher"/> is not used: it misses symbolic link replacement in Kubernetes.
/// </summary>
internal sealed class TokenFileSource(string path, TimeSpan refreshInterval, TimeProvider timeProvider, VaultTelemetry telemetry)
{
    private const int MaxTokenFileSize = 16 * 1024;
    private const string ReloadKind = "token";

    private readonly Lock _gate = new();
    private State? _state;

    /// <summary>Returns the current token.</summary>
    /// <exception cref="KeyProviderException">The file is unavailable or empty, and there is no prior token.</exception>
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
                // The file may be unavailable while being replaced. The prior token works until the server rejects it.
                Volatile.Write(ref _state, state with { CheckedAt = timeProvider.GetTimestamp() });
                telemetry.RecordReload(ReloadKind, isApplied: false);
                return state.Token;
            }
        }
    }

    /// <summary>Rereads the file after a 403 response.</summary>
    /// <param name="rejectedToken">The token the server rejected.</param>
    /// <returns><see langword="true"/> if a different token is now available.</returns>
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
                telemetry.RecordReload(ReloadKind, isApplied: false);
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
            return Read(stream, new byte[MaxTokenFileSize], previous, modifiedAt, checkedAt);
        }
        catch (Exception exception) when (exception is IOException or UnauthorizedAccessException)
        {
            throw Unavailable(exception);
        }
    }

    /// <summary>Reads the token from the opened file.</summary>
    /// <param name="stream">Contents of the file.</param>
    /// <param name="buffer">Empty buffer of the largest file size. Zeroed on return, also when the read fails halfway.</param>
    /// <param name="previous">Current state.</param>
    /// <param name="modifiedAt">Modification time of the file.</param>
    /// <param name="checkedAt">Time of this check.</param>
    internal State Read(Stream stream, byte[] buffer, State? previous, DateTime modifiedAt, long checkedAt)
    {
        try
        {
            var length = stream.ReadAtLeast(buffer, buffer.Length, throwOnEndOfStream: false);
            var content = buffer.AsSpan(0, length).Trim(" \t\r\n"u8);
            var hash = SHA256.HashData(content);
            if (previous is not null && hash.AsSpan().SequenceEqual(previous.Hash))
            {
                return Save(previous with { CheckedAt = checkedAt, ModifiedAt = modifiedAt });
            }

            // Only visible ASCII characters are allowed: otherwise the value could inject an HTTP header.
            if (content.IsEmpty || length == buffer.Length || content.ContainsAnyExceptInRange((byte)'!', (byte)'~'))
            {
                throw Unavailable(null);
            }

            var state = Save(new State(System.Text.Encoding.ASCII.GetString(content), hash, modifiedAt, checkedAt));
            if (previous is not null)
            {
                telemetry.RecordReload(ReloadKind, isApplied: true);
            }

            return state;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(buffer);
        }
    }

    /// <summary>The modification time of the link itself does not change, so the final target file is used.</summary>
    private string ResolvePath() => File.ResolveLinkTarget(path, returnFinalTarget: true)?.FullName ?? path;

    private State Save(State state)
    {
        Volatile.Write(ref _state, state);
        return state;
    }

    private static KeyProviderException Unavailable(Exception? exception) => new(
        KeyshiftErrorCode.ProviderUnavailable, "the token file is unavailable or invalid.", isTransient: true, exception);

    internal sealed record State(string Token, byte[] Hash, DateTime ModifiedAt, long CheckedAt)
    {
        public override string ToString() => nameof(TokenFileSource);
    }
}

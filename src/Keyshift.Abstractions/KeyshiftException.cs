using System.Globalization;
using System.Security.Cryptography;

namespace Levante.Keyshift;

/// <summary>
/// Base type of all SDK failures. The message starts with the <c>LKS####</c> code and contains no keys, tokens or
/// context values.
/// </summary>
public abstract class KeyshiftException : CryptographicException
{
    /// <summary>Creates the exception.</summary>
    /// <param name="code">Failure reason.</param>
    /// <param name="message">Description without secrets or context values.</param>
    /// <param name="isTransient">Whether retrying the operation later makes sense.</param>
    /// <param name="innerException">The original exception.</param>
    protected KeyshiftException(
        KeyshiftErrorCode code, string message, bool isTransient = false, Exception? innerException = null)
        : base(string.Create(CultureInfo.InvariantCulture, $"LKS{(int)code:D4}: {message}"), innerException)
    {
        Code = code;
        IsTransient = isTransient;
    }

    /// <summary>Failure reason.</summary>
    public KeyshiftErrorCode Code { get; }

    /// <summary>Whether retrying the operation later makes sense. Any retries of the adapter are already done.</summary>
    public bool IsTransient { get; }
}

/// <summary>The container is corrupted or has an unsupported format.</summary>
/// <param name="code"><see cref="KeyshiftErrorCode.InvalidEnvelope"/> or <see cref="KeyshiftErrorCode.UnsupportedFormat"/>.</param>
/// <param name="message">Description without secrets.</param>
public sealed class EnvelopeFormatException(KeyshiftErrorCode code, string message)
    : KeyshiftException(code, message);

/// <summary>Authentication failed: the data was modified, or the context or key differs.</summary>
/// <param name="message">Description without secrets.</param>
public sealed class EnvelopeAuthenticationException(string message)
    : KeyshiftException(KeyshiftErrorCode.AuthenticationFailed, message);

/// <summary>The operation is forbidden by the policy. The KMS was not called.</summary>
/// <param name="message">Description without secrets.</param>
public sealed class KeyshiftPolicyException(string message)
    : KeyshiftException(KeyshiftErrorCode.PolicyViolation, message);

/// <summary>Key provider failure. Thrown by <see cref="IKeyWrappingProvider"/> implementations.</summary>
/// <param name="code">One of the <c>30##</c> codes.</param>
/// <param name="message">Description without key names, addresses or tokens.</param>
/// <param name="isTransient">Whether retrying the operation later makes sense.</param>
/// <param name="innerException">The original exception. Must not contain secrets.</param>
public sealed class KeyProviderException(
    KeyshiftErrorCode code, string message, bool isTransient = false, Exception? innerException = null)
    : KeyshiftException(code, message, isTransient, innerException);

/// <summary>The local load limiter rejected the KMS call.</summary>
/// <param name="message">Description without secrets.</param>
public sealed class KeyshiftOverloadedException(string message)
    : KeyshiftException(KeyshiftErrorCode.Overloaded, message, isTransient: true);

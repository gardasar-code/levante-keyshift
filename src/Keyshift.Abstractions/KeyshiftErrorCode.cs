namespace Levante.Keyshift;

/// <summary>Failure reason. The numeric value appears in the exception message as <c>LKS####</c>.</summary>
public enum KeyshiftErrorCode
{
    /// <summary>No code set. The SDK does not use this value.</summary>
    None = 0,

    /// <summary>The data is not a valid container.</summary>
    InvalidEnvelope = 1001,

    /// <summary>The format version or algorithm is not supported by this build.</summary>
    UnsupportedFormat = 1002,

    /// <summary>The data was modified, or the context or key does not match the container.</summary>
    AuthenticationFailed = 1003,

    /// <summary>The policy forbids the operation or route.</summary>
    PolicyViolation = 2001,

    /// <summary>The key is missing or unavailable. The causes are deliberately not distinguished.</summary>
    KeyUnavailable = 3001,

    /// <summary>The KMS is unavailable.</summary>
    ProviderUnavailable = 3002,

    /// <summary>The KMS did not respond within the allotted time.</summary>
    ProviderTimeout = 3003,

    /// <summary>The KMS rejected the request or returned an invalid response.</summary>
    ProviderRejected = 3004,

    /// <summary>The local queue of KMS calls is full.</summary>
    Overloaded = 4001,
}

namespace Levante.Keyshift;

/// <summary>
/// Optional addition to <see cref="IKeyWrappingProvider"/>: lets the core reject a policy with a key that the provider
/// does not have, before the policy replaces the working one.
/// </summary>
/// <remarks>
/// Implement it on the same object as <see cref="IKeyWrappingProvider"/>. A wrapper around a provider must forward it
/// explicitly, otherwise the routes are not checked.
/// </remarks>
public interface IKeyRouteValidator
{
    /// <summary>Tells whether the provider can serve the key for at least one tenant.</summary>
    /// <remarks>
    /// The answer is local: no network calls and no waiting. It does not prove that the key exists in the KMS or that access
    /// to it is granted. When in doubt, return <see langword="true"/>: the missing key is then found on the call.
    /// </remarks>
    /// <param name="keyId">
    /// Logical key name from the policy, as is. It may contain the <c>{tenant}</c> marker, which stands for 32 lowercase
    /// hexadecimal digits.
    /// </param>
    /// <returns><see langword="false"/> only if the key is certainly absent for every tenant.</returns>
    bool CanServe(string keyId);
}

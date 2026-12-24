using System.Collections.Frozen;
using Levante.Keyshift.Crypto;
using Levante.Keyshift.Format;

namespace Levante.Keyshift.Policies;

/// <summary>Immutable validated set of policies. A single operation uses exactly one snapshot.</summary>
internal sealed class PolicySnapshot
{
    private readonly FrozenDictionary<string, Policy> _policies;

    private PolicySnapshot(FrozenDictionary<string, Policy> policies) => _policies = policies;

    /// <summary>Builds a snapshot. Error texts contain option paths but not their values.</summary>
    /// <param name="options">Options.</param>
    /// <param name="providers">Registered providers.</param>
    /// <param name="errors">List of errors; empty on success.</param>
    /// <returns>The snapshot, or <see langword="null"/> if there are errors.</returns>
    public static PolicySnapshot? TryCreate(
        KeyshiftOptions options, IReadOnlyList<IKeyWrappingProvider> providers, out IReadOnlyList<string> errors)
    {
        var failures = new List<string>();
        errors = failures;

        var registry = new Dictionary<string, IKeyWrappingProvider>(StringComparer.Ordinal);
        foreach (var provider in providers)
        {
            if (!EnvelopeFormat.IsValidId(provider.ProviderId))
            {
                failures.Add("LKS5201: a registered provider name does not match [a-z][a-z0-9-]{0,62}.");
            }
            else if (!registry.TryAdd(provider.ProviderId, provider))
            {
                failures.Add("LKS5202: two providers are registered under the same name.");
            }
        }

        foreach (var (name, mode) in options.Providers)
        {
            if (!registry.ContainsKey(name))
            {
                failures.Add("LKS5203: Providers contains a name under which no provider is registered.");
            }

            if (!Enum.IsDefined(mode.Mode))
            {
                failures.Add("LKS5204: Providers contains an unknown mode.");
            }
        }

        if (options.Policies.Count == 0)
        {
            failures.Add("LKS5205: Policies contains no policies.");
        }

        var policies = new Dictionary<string, Policy>(StringComparer.Ordinal);
        for (var index = 0; index < options.Policies.Count; index++)
        {
            var source = options.Policies[index];
            var path = $"Policies[{index}]";
            var before = failures.Count;
            CheckPolicy(source, path, failures);
            var write = CreateRoute(source.Write, $"{path}.Write", registry, failures);
            if (source.Write is { } target
                && options.Providers.TryGetValue(target.ProviderId ?? "", out var mode)
                && mode.Mode == ProviderMode.ReadOnly)
            {
                failures.Add($"LKS5206: {path}.Write points to a provider in ReadOnly mode.");
            }

            var read = new List<KeyRoute>(source.Read.Count);
            for (var i = 0; i < source.Read.Count; i++)
            {
                if (CreateRoute(source.Read[i], $"{path}.Read[{i}]", registry, failures) is { } route)
                {
                    read.Add(route);
                }
            }

            if (failures.Count != before || write is null)
            {
                continue;
            }

            var policy = new Policy(
                write,
                [.. read],
                source.MaxPlaintextSize,
                source.Tenants.Mode == TenantMode.List ? source.Tenants.Allowed.ToFrozenSet() : null);
            if (!policies.TryAdd(source.Purpose, policy))
            {
                failures.Add($"LKS5207: {path}.Purpose is already described by another policy.");
            }
        }

        return failures.Count == 0 ? new PolicySnapshot(policies.ToFrozenDictionary(StringComparer.Ordinal)) : null;
    }

    /// <summary>Returns the write route and checks the data size.</summary>
    /// <exception cref="KeyshiftPolicyException">The context or size is not allowed.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context, int plaintextSize)
    {
        var policy = GetPolicy(context);
        return plaintextSize <= policy.MaxPlaintextSize
            ? policy.Write.Resolve(context.TenantId)
            : throw new KeyshiftPolicyException("data size exceeds the policy limit.");
    }

    /// <summary>Returns the current write route without checking the size.</summary>
    /// <exception cref="KeyshiftPolicyException">The context is not allowed.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context) => GetPolicy(context).Write.Resolve(context.TenantId);

    /// <summary>Finds an allowed route that fully matches the envelope.</summary>
    /// <exception cref="KeyshiftPolicyException">The context or route is not allowed.</exception>
    public (ResolvedRoute Route, bool IsWriteRoute) ResolveRead(
        in EncryptionContext context, ReadOnlySpan<byte> envelope, EnvelopeLayout layout)
    {
        var policy = GetPolicy(context);
        var providerId = envelope[layout.ProviderId];
        var keyId = envelope[layout.KeyId];

        var route = policy.Write.Resolve(context.TenantId);
        if (route.Matches(providerId, keyId, layout.AlgorithmId))
        {
            return (route, true);
        }

        foreach (var candidate in policy.Read)
        {
            route = candidate.Resolve(context.TenantId);
            if (route.Matches(providerId, keyId, layout.AlgorithmId))
            {
                return (route, false);
            }
        }

        throw new KeyshiftPolicyException("the envelope route is not allowed for this context.");
    }

    private static void CheckPolicy(PolicyOptions policy, string path, List<string> failures)
    {
        if (!EncryptionContext.TryCreate(Guid.AllBitsSet, policy.Purpose, "-", out _))
        {
            failures.Add($"LKS5208: {path}.Purpose must be from 1 to 256 bytes of valid UTF-8.");
        }

        if (policy.MaxPlaintextSize is < 0 or > EnvelopeFormat.MaxPlaintextSize)
        {
            failures.Add($"LKS5209: {path}.MaxPlaintextSize must be from 0 to 16 MiB.");
        }

        var tenants = policy.Tenants;
        if (!Enum.IsDefined(tenants.Mode))
        {
            failures.Add($"LKS5210: {path}.Tenants.Mode is unknown.");
        }

        if ((tenants.Mode == TenantMode.List) != (tenants.Allowed.Count > 0) || tenants.Allowed.Contains(Guid.Empty))
        {
            failures.Add($"LKS5211: {path}.Tenants.Allowed is set only in List mode and without empty values.");
        }

        if (policy.Write is { } write && KeyRoute.IsTemplate(write.KeyId) != (tenants.Mode == TenantMode.KeyTemplate))
        {
            failures.Add($"LKS5212: {path}.Write.KeyId must contain {{tenant}} only in KeyTemplate mode.");
        }
    }

    private static KeyRoute? CreateRoute(
        RouteOptions? route, string path, Dictionary<string, IKeyWrappingProvider> registry, List<string> failures)
    {
        if (route is null)
        {
            failures.Add($"LKS5213: {path} is not set.");
            return null;
        }

        var before = failures.Count;
        if (!registry.TryGetValue(route.ProviderId ?? "", out var provider))
        {
            failures.Add($"LKS5214: {path}.ProviderId is not registered.");
        }

        // The sample tenant starts with a digit: a name that is valid for it is valid for every tenant.
        if (!EnvelopeFormat.IsValidId(KeyRoute.Substitute(route.KeyId, Guid.Empty)))
        {
            failures.Add($"LKS5215: {path}.KeyId does not match [a-z][a-z0-9-]{{0,62}} after tenant substitution.");
        }

        if (!EnvelopeCipher.IsSupported(route.AlgorithmId))
        {
            failures.Add($"LKS5216: {path}.AlgorithmId is not supported by this version of the SDK or by the platform.");
        }

        // Asked only about a well-formed route. A provider without the interface is not checked (ADR-016).
        if (failures.Count == before && provider is IKeyRouteValidator validator && !validator.CanServe(route.KeyId))
        {
            failures.Add($"LKS5219: {path}.KeyId is not among the keys of the provider.");
        }

        return failures.Count == before ? new KeyRoute(provider!, route.KeyId, route.AlgorithmId) : null;
    }

    private Policy GetPolicy(in EncryptionContext context)
    {
        if (!context.IsValid)
        {
            throw new ArgumentException("LKS5004: the context was not created via EncryptionContext.Create.", nameof(context));
        }

        // The reason is not specified: an unknown purpose and a foreign tenant are indistinguishable from the outside.
        return _policies.TryGetValue(context.Purpose, out var policy)
            && policy.AllowedTenants?.Contains(context.TenantId) != false
                ? policy
                : throw new KeyshiftPolicyException("the context is not allowed by the policy.");
    }

    private sealed record Policy(
        KeyRoute Write, KeyRoute[] Read, int MaxPlaintextSize, FrozenSet<Guid>? AllowedTenants);
}

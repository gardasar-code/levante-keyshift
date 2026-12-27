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
        var usages = new List<KeyUsage>();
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

            var indexes = CreateIndexes(source, path, registry, usages, failures);
            usages.AddRange(source.Read.Append(source.Write).OfType<RouteOptions>()
                .Select(static x => new KeyUsage(x.ProviderId ?? "", x.KeyId ?? "", IndexPath: null)));
            if (failures.Count != before || write is null)
            {
                continue;
            }

            var policy = new Policy(
                write,
                [.. read],
                indexes,
                source.MaxPlaintextSize,
                source.Tenants.Mode == TenantMode.List ? source.Tenants.Allowed.ToFrozenSet() : null);
            if (!policies.TryAdd(source.Purpose, policy))
            {
                failures.Add($"LKS5207: {path}.Purpose is already described by another policy.");
            }
        }

        CheckIndexKeys(usages, registry, failures);
        return failures.Count == 0 ? new PolicySnapshot(policies.ToFrozenDictionary(StringComparer.Ordinal)) : null;
    }

    /// <summary>Returns the write route and checks the data size.</summary>
    /// <exception cref="KeyshiftPolicyException">The context or size is not allowed.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context, int plaintextSize)
    {
        var policy = GetPolicy(context);
        return plaintextSize <= policy.MaxPlaintextSize
            ? policy.Write.Resolve(context.TenantId)
            : throw TooLarge();
    }

    /// <summary>Returns the current write route without checking the size.</summary>
    /// <exception cref="KeyshiftPolicyException">The context is not allowed.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context) => GetPolicy(context).Write.Resolve(context.TenantId);

    /// <summary>Returns the route to the index key and checks the size of the value.</summary>
    /// <exception cref="KeyshiftPolicyException">The context, index or size is not allowed.</exception>
    public ResolvedRoute ResolveIndex(in SearchIndexContext context, int valueSize)
    {
        if (!context.IsValid)
        {
            throw new ArgumentException("LKS5008: the context was not created via SearchIndexContext.Create.", nameof(context));
        }

        var policy = GetPolicy(context.TenantId, context.Purpose);
        if (!policy.Indexes.TryGetValue(context.IndexName, out var route))
        {
            throw NotAllowed();
        }

        return valueSize <= policy.MaxPlaintextSize ? route.Resolve(context.TenantId) : throw TooLarge();
    }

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

    private static FrozenDictionary<string, KeyRoute> CreateIndexes(
        PolicyOptions policy,
        string policyPath,
        Dictionary<string, IKeyWrappingProvider> registry,
        List<KeyUsage> usages,
        List<string> failures)
    {
        var indexes = new Dictionary<string, KeyRoute>(StringComparer.Ordinal);
        for (var i = 0; i < policy.Indexes.Count; i++)
        {
            var path = $"{policyPath}.Indexes[{i}]";
            var source = policy.Indexes[i];
            var route = CreateRoute(
                source is null ? null : new RouteOptions { ProviderId = source.ProviderId, KeyId = source.KeyId }, path, registry, failures);
            if (source is null)
            {
                continue;
            }

            if (!EnvelopeFormat.IsValidId(source.Name ?? "") || indexes.ContainsKey(source.Name!))
            {
                failures.Add($"LKS5220: {path}.Name must match [a-z][a-z0-9-]{{0,62}} and be unique in the policy.");
            }

            if (registry.TryGetValue(source.ProviderId ?? "", out var provider)
                && !(provider is IIndexKeyProvider && provider.Capabilities.HasFlag(ProviderCapabilities.SearchIndex)))
            {
                failures.Add($"LKS5221: {path}.ProviderId does not support search indexes.");
            }

            // Otherwise deleting the keys of one tenant would leave a way to check guesses against its indexes.
            if (policy.Tenants.Mode == TenantMode.KeyTemplate && !KeyRoute.IsTemplate(source.KeyId))
            {
                failures.Add($"LKS5222: {path}.KeyId must contain {{tenant}} in KeyTemplate mode.");
            }

            usages.Add(new KeyUsage(source.ProviderId ?? "", source.KeyId ?? "", path));
            if (route is not null)
            {
                indexes.TryAdd(source.Name ?? "", route);
            }
        }

        return indexes.ToFrozenDictionary(StringComparer.Ordinal);
    }

    /// <summary>
    /// An index key is used for one index only. Access to a shared key would mean both reading data and guessing values, and a replacement
    /// index with the same key would replace nothing.
    /// </summary>
    private static void CheckIndexKeys(
        List<KeyUsage> usages, Dictionary<string, IKeyWrappingProvider> registry, List<string> failures)
    {
        if (usages.TrueForAll(static x => x.IndexPath is null))
        {
            return;
        }

        var addresses = usages.ConvertAll(x => GetKeyAddresses(x, registry));
        for (var i = 0; i < usages.Count; i++)
        {
            var usage = usages[i];
            if (usage.IndexPath is null)
            {
                continue;
            }

            if (usages.Where((_, other) => other != i).Any(usage.CanMeet))
            {
                failures.Add($"LKS5223: {usage.IndexPath}.KeyId is also used by a route or by another index.");
            }
            else if (addresses.Where((_, other) => other != i).Any(x => CanMeet(addresses[i], x)))
            {
                failures.Add(
                    $"LKS5224: {usage.IndexPath}.KeyId is another name of a KMS key that is also used by a route or by another index.");
            }
        }
    }

    /// <summary>Asks the provider only about a well-formed name. One without search indexes does not tell where its keys are.</summary>
    private static IReadOnlyList<string> GetKeyAddresses(KeyUsage usage, Dictionary<string, IKeyWrappingProvider> registry) =>
        registry.TryGetValue(usage.ProviderId, out var provider)
        && provider is IIndexKeyProvider indexProvider
        && provider.Capabilities.HasFlag(ProviderCapabilities.SearchIndex)
        && EnvelopeFormat.IsValidId(KeyRoute.Substitute(usage.KeyId, Guid.Empty))
            ? indexProvider.GetKeyAddresses(usage.KeyId) ?? []
            : [];

    private static bool CanMeet(IReadOnlyList<string> addresses, IReadOnlyList<string> otherAddresses) =>
        addresses.Any(x => otherAddresses.Any(y => TenantTemplate.CanMeet(x, y)));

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

        return GetPolicy(context.TenantId, context.Purpose);
    }

    private Policy GetPolicy(Guid tenantId, string purpose) =>
        _policies.TryGetValue(purpose, out var policy) && policy.AllowedTenants?.Contains(tenantId) != false
            ? policy
            : throw NotAllowed();

    /// <summary>The reason is not specified: an unknown purpose and a foreign tenant are indistinguishable from the outside.</summary>
    private static KeyshiftPolicyException NotAllowed() => new("the context is not allowed by the policy.");

    private static KeyshiftPolicyException TooLarge() => new("data size exceeds the policy limit.");

    private sealed record Policy(
        KeyRoute Write,
        KeyRoute[] Read,
        FrozenDictionary<string, KeyRoute> Indexes,
        int MaxPlaintextSize,
        FrozenSet<Guid>? AllowedTenants);

    /// <summary>Key named in the options. <see cref="IndexPath"/> is set only for an index key.</summary>
    private sealed record KeyUsage(string ProviderId, string KeyId, string? IndexPath)
    {
        public bool CanMeet(KeyUsage other) =>
            string.Equals(ProviderId, other.ProviderId, StringComparison.Ordinal) && TenantTemplate.CanMeet(KeyId, other.KeyId);
    }
}

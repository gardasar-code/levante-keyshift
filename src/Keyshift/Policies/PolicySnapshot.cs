using System.Collections.Frozen;
using Levante.Keyshift.Format;

namespace Levante.Keyshift.Policies;

/// <summary>Неизменяемый проверенный набор политик. Одна операция использует ровно один снимок.</summary>
internal sealed class PolicySnapshot
{
    private readonly FrozenDictionary<string, Policy> _policies;

    private PolicySnapshot(FrozenDictionary<string, Policy> policies) => _policies = policies;

    /// <summary>Строит снимок. Тексты ошибок содержат пути настроек, но не их значения.</summary>
    /// <param name="options">Настройки.</param>
    /// <param name="providers">Зарегистрированные провайдеры.</param>
    /// <param name="errors">Список ошибок, пустой при успехе.</param>
    /// <returns>Снимок или <see langword="null"/>, если есть ошибки.</returns>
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
                failures.Add("LKS5201: имя зарегистрированного провайдера не соответствует [a-z][a-z0-9-]{0,62}.");
            }
            else if (!registry.TryAdd(provider.ProviderId, provider))
            {
                failures.Add("LKS5202: два провайдера зарегистрированы под одним именем.");
            }
        }

        foreach (var (name, mode) in options.Providers)
        {
            if (!registry.ContainsKey(name))
            {
                failures.Add("LKS5203: Providers содержит имя, под которым провайдер не зарегистрирован.");
            }

            if (!Enum.IsDefined(mode.Mode))
            {
                failures.Add("LKS5204: Providers содержит неизвестный режим.");
            }
        }

        if (options.Policies.Count == 0)
        {
            failures.Add("LKS5205: Policies не содержит ни одной политики.");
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
                && options.Providers.TryGetValue(target.ProviderId, out var mode)
                && mode.Mode == ProviderMode.ReadOnly)
            {
                failures.Add($"LKS5206: {path}.Write указывает на провайдер в режиме ReadOnly.");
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
                failures.Add($"LKS5207: {path}.Purpose уже описан другой политикой.");
            }
        }

        return failures.Count == 0 ? new PolicySnapshot(policies.ToFrozenDictionary(StringComparer.Ordinal)) : null;
    }

    /// <summary>Возвращает маршрут записи и проверяет размер данных.</summary>
    /// <exception cref="KeyshiftPolicyException">Контекст или размер не разрешены.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context, int plaintextSize)
    {
        var policy = GetPolicy(context);
        return plaintextSize <= policy.MaxPlaintextSize
            ? policy.Write.Resolve(context.TenantId)
            : throw new KeyshiftPolicyException("размер данных превышает предел политики.");
    }

    /// <summary>Возвращает текущий маршрут записи без проверки размера.</summary>
    /// <exception cref="KeyshiftPolicyException">Контекст не разрешён.</exception>
    public ResolvedRoute ResolveWrite(in EncryptionContext context) => GetPolicy(context).Write.Resolve(context.TenantId);

    /// <summary>Находит разрешённый маршрут, полностью совпадающий с контейнером.</summary>
    /// <exception cref="KeyshiftPolicyException">Контекст или маршрут не разрешены.</exception>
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

        throw new KeyshiftPolicyException("маршрут контейнера не разрешён для этого контекста.");
    }

    private static void CheckPolicy(PolicyOptions policy, string path, List<string> failures)
    {
        if (!EncryptionContext.TryCreate(Guid.AllBitsSet, policy.Purpose, "-", out _))
        {
            failures.Add($"LKS5208: {path}.Purpose должен занимать от 1 до 256 байт корректного UTF-8.");
        }

        if (policy.MaxPlaintextSize is < 0 or > EnvelopeFormat.MaxPlaintextSize)
        {
            failures.Add($"LKS5209: {path}.MaxPlaintextSize должен быть от 0 до 16 MiB.");
        }

        var tenants = policy.Tenants;
        if (!Enum.IsDefined(tenants.Mode))
        {
            failures.Add($"LKS5210: {path}.Tenants.Mode неизвестен.");
        }

        if ((tenants.Mode == TenantMode.List) != (tenants.Allowed.Count > 0) || tenants.Allowed.Contains(Guid.Empty))
        {
            failures.Add($"LKS5211: {path}.Tenants.Allowed заполняется только в режиме List и без пустых значений.");
        }

        if (policy.Write is { } write && KeyRoute.IsTemplate(write.KeyId) != (tenants.Mode == TenantMode.KeyTemplate))
        {
            failures.Add($"LKS5212: {path}.Write.KeyId должен содержать {{tenant}} только в режиме KeyTemplate.");
        }
    }

    private static KeyRoute? CreateRoute(
        RouteOptions? route, string path, Dictionary<string, IKeyWrappingProvider> registry, List<string> failures)
    {
        if (route is null)
        {
            failures.Add($"LKS5213: {path} не задан.");
            return null;
        }

        var before = failures.Count;
        if (!registry.TryGetValue(route.ProviderId, out var provider))
        {
            failures.Add($"LKS5214: {path}.ProviderId не зарегистрирован.");
        }

        if (!EnvelopeFormat.IsValidId(KeyRoute.Substitute(route.KeyId, Guid.AllBitsSet)))
        {
            failures.Add($"LKS5215: {path}.KeyId не соответствует [a-z][a-z0-9-]{{0,62}} после подстановки арендатора.");
        }

        if (route.AlgorithmId != EnvelopeFormat.Aes256Gcm)
        {
            failures.Add($"LKS5216: {path}.AlgorithmId не поддерживается.");
        }

        return failures.Count == before ? new KeyRoute(provider!, route.KeyId, route.AlgorithmId) : null;
    }

    private Policy GetPolicy(in EncryptionContext context)
    {
        if (!context.IsValid)
        {
            throw new ArgumentException("LKS5004: контекст не создан через EncryptionContext.Create.", nameof(context));
        }

        // Причина не уточняется: неизвестное назначение и чужой арендатор неразличимы снаружи.
        return _policies.TryGetValue(context.Purpose, out var policy)
            && policy.AllowedTenants?.Contains(context.TenantId) != false
                ? policy
                : throw new KeyshiftPolicyException("контекст не разрешён политикой.");
    }

    private sealed record Policy(
        KeyRoute Write, KeyRoute[] Read, int MaxPlaintextSize, FrozenSet<Guid>? AllowedTenants);
}

using System.Net.Http.Json;
using System.Text.Json;

namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Административные операции стенда. В SDK их нет намеренно.</summary>
internal sealed class TransitAdmin : IDisposable
{
    private readonly HttpClient _http;

    /// <param name="address">HTTP-адрес сервера стенда.</param>
    /// <param name="rootToken">Корневой токен.</param>
    /// <param name="namespace">Namespace, в котором выполняются операции. По умолчанию корневой.</param>
    public TransitAdmin(Uri address, string rootToken, string? @namespace = null)
    {
        _http = new HttpClient { BaseAddress = address };
        _http.DefaultRequestHeaders.Add("X-Vault-Token", rootToken);
        if (@namespace is not null)
        {
            _http.DefaultRequestHeaders.Add("X-Vault-Namespace", @namespace);
        }
    }

    /// <summary>Политика только с указанными операциями над одним ключом.</summary>
    public static string CreatePolicy(string keyName, params string[] operations) => string.Join(
        '\n', operations.Select(x => $$"""path "transit/{{x}}/{{keyName}}" { capabilities = ["update"] }"""));

    /// <summary>Атомарно заменяет файл токена, доступный только текущему пользователю.</summary>
    public static async Task WriteTokenFileAsync(string path, string token, CancellationToken cancellationToken)
    {
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        var temporary = $"{path}.{Guid.NewGuid():N}";
        var options = new FileStreamOptions { Mode = FileMode.CreateNew, Access = FileAccess.Write };
        if (!OperatingSystem.IsWindows())
        {
            options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
        }

        await using (var writer = new StreamWriter(temporary, options))
        {
            await writer.WriteAsync(token.AsMemory(), cancellationToken);
        }

        File.Move(temporary, path, overwrite: true);
    }

    public Task EnableTransitAsync(CancellationToken cancellationToken) =>
        PostAsync("sys/mounts/transit", new { type = "transit" }, cancellationToken);

    public Task CreateKeyAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}", new { type = "aes256-gcm96" }, cancellationToken);

    public Task RotateKeyAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}/rotate", new { }, cancellationToken);

    /// <summary>Запрещает расшифровывать версии ключа ниже указанной.</summary>
    public Task SetMinDecryptionVersionAsync(string name, int version, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}/config", new { min_decryption_version = version }, cancellationToken);

    public Task WritePolicyAsync(string name, string policy, CancellationToken cancellationToken) =>
        PostAsync($"sys/policies/acl/{name}", new { policy }, cancellationToken);

    public async Task<string> CreateTokenAsync(string policy, CancellationToken cancellationToken)
    {
        var response = await PostAsync(
            "auth/token/create", new { policies = new[] { policy }, no_default_policy = true, ttl = "24h" }, cancellationToken);
        return response.GetProperty("auth").GetProperty("client_token").GetString()!;
    }

    public Task RevokeTokenAsync(string token, CancellationToken cancellationToken) =>
        PostAsync("auth/token/revoke", new { token }, cancellationToken);

    /// <summary>Создаёт namespace внутри текущего. Есть в OpenBao и Vault Enterprise.</summary>
    public Task CreateNamespaceAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"sys/namespaces/{name}", new { }, cancellationToken);

    /// <summary>
    /// Включает AppRole и создаёт роль, чьи токены нельзя продлить дальше <paramref name="ttl"/>.
    /// </summary>
    /// <returns>Идентификатор роли и секрет для входа.</returns>
    public async Task<(string RoleId, string SecretId)> CreateAppRoleAsync(
        string role, string policy, TimeSpan ttl, CancellationToken cancellationToken)
    {
        var seconds = $"{(int)ttl.TotalSeconds}s";
        await PostAsync("sys/auth/approle", new { type = "approle" }, cancellationToken);
        await PostAsync(
            $"auth/approle/role/{role}",
            new { token_policies = new[] { policy }, token_no_default_policy = true, token_ttl = seconds, token_max_ttl = seconds },
            cancellationToken);
        var roleId = await GetAsync($"auth/approle/role/{role}/role-id", cancellationToken);
        var secretId = await PostAsync($"auth/approle/role/{role}/secret-id", new { }, cancellationToken);
        return (
            roleId.GetProperty("data").GetProperty("role_id").GetString()!,
            secretId.GetProperty("data").GetProperty("secret_id").GetString()!);
    }

    /// <summary>Проверяет, принимает ли сервер токен.</summary>
    public async Task<bool> IsTokenValidAsync(string token, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("v1/auth/token/lookup-self", UriKind.Relative));
        request.Headers.Add("X-Vault-Token", token);

        // Заголовок корневого токена не должен подменить проверяемый, поэтому запрос идёт мимо общих заголовков.
        using var http = new HttpClient { BaseAddress = _http.BaseAddress };
        using var response = await http.SendAsync(request, cancellationToken);
        return response.IsSuccessStatusCode;
    }

    public void Dispose() => _http.Dispose();

    private async Task<JsonElement> GetAsync(string path, CancellationToken cancellationToken)
    {
        using var response = await _http.GetAsync(new Uri($"v1/{path}", UriKind.Relative), cancellationToken);
        response.EnsureSuccessStatusCode();
        return JsonSerializer.Deserialize<JsonElement>(await response.Content.ReadAsByteArrayAsync(cancellationToken));
    }

    private async Task<JsonElement> PostAsync<T>(string path, T body, CancellationToken cancellationToken)
    {
        using var response = await _http.PostAsJsonAsync(new Uri($"v1/{path}", UriKind.Relative), body, cancellationToken);
        response.EnsureSuccessStatusCode();
        var content = await response.Content.ReadAsByteArrayAsync(cancellationToken);
        return content.Length == 0 ? default : JsonSerializer.Deserialize<JsonElement>(content);
    }
}

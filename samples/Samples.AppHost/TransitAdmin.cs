using System.Net.Http.Json;
using System.Text.Json;

namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Административные операции стенда. В SDK их нет намеренно.</summary>
internal sealed class TransitAdmin : IDisposable
{
    private readonly HttpClient _http;

    public TransitAdmin(Uri address, string rootToken)
    {
        _http = new HttpClient { BaseAddress = address };
        _http.DefaultRequestHeaders.Add("X-Vault-Token", rootToken);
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

    public void Dispose() => _http.Dispose();

    private async Task<JsonElement> PostAsync<T>(string path, T body, CancellationToken cancellationToken)
    {
        using var response = await _http.PostAsJsonAsync(new Uri($"v1/{path}", UriKind.Relative), body, cancellationToken);
        response.EnsureSuccessStatusCode();
        var content = await response.Content.ReadAsByteArrayAsync(cancellationToken);
        return content.Length == 0 ? default : JsonSerializer.Deserialize<JsonElement>(content);
    }
}

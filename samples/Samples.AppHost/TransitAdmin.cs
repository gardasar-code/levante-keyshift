using System.Net;
using System.Net.Http.Json;
using System.Text.Json;

namespace Levante.Keyshift.Samples.AppHost;

/// <summary>Stand administrative operations. They are intentionally absent from the SDK.</summary>
internal sealed class TransitAdmin : IDisposable
{
    private readonly HttpClient _http;

    /// <param name="address">HTTP address of the stand server.</param>
    /// <param name="rootToken">Root token.</param>
    /// <param name="namespace">Namespace in which the operations run. The root one by default.</param>
    public TransitAdmin(Uri address, string rootToken, string? @namespace = null)
    {
        _http = new HttpClient { BaseAddress = address };
        _http.DefaultRequestHeaders.Add("X-Vault-Token", rootToken);
        if (@namespace is not null)
        {
            _http.DefaultRequestHeaders.Add("X-Vault-Namespace", @namespace);
        }
    }

    /// <summary>Policy with only the specified operations on a single key.</summary>
    public static string CreatePolicy(string keyName, params string[] operations) => string.Join(
        '\n', operations.Select(x => $$"""path "transit/{{x}}/{{keyName}}" { capabilities = ["update"] }"""));

    /// <summary>Atomically replaces the token file, accessible only to the current user.</summary>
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

    public Task CreateKeyAsync(string name, CancellationToken cancellationToken, string type = "aes256-gcm96") =>
        PostAsync($"transit/keys/{name}", new { type }, cancellationToken);

    /// <summary>Creates a key that can only calculate a search index.</summary>
    public Task CreateIndexKeyAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}", new { type = "hmac", key_size = 32 }, cancellationToken);

    public Task RotateKeyAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}/rotate", new { }, cancellationToken);

    /// <summary>The version that new wraps use. An application role has no permission to read it.</summary>
    public async Task<int> GetLatestKeyVersionAsync(string name, CancellationToken cancellationToken) =>
        (await GetAsync($"transit/keys/{name}", cancellationToken)).GetProperty("data").GetProperty("latest_version").GetInt32();

    /// <summary>Forbids decrypting key versions below the specified one.</summary>
    public Task SetMinDecryptionVersionAsync(string name, int version, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}/config", new { min_decryption_version = version }, cancellationToken);

    /// <summary>Tells whether the key exists.</summary>
    public async Task<bool> KeyExistsAsync(string name, CancellationToken cancellationToken)
    {
        using var response = await _http.GetAsync(new Uri($"v1/transit/keys/{name}", UriKind.Relative), cancellationToken);
        if (response.StatusCode == HttpStatusCode.NotFound)
        {
            return false;
        }

        response.EnsureSuccessStatusCode();
        return true;
    }

    /// <summary>Permits deleting the key. By default the server refuses it.</summary>
    public Task AllowKeyDeletionAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"transit/keys/{name}/config", new { deletion_allowed = true }, cancellationToken);

    /// <summary>Deletes all versions of the key. This cannot be undone.</summary>
    public async Task DeleteKeyAsync(string name, CancellationToken cancellationToken)
    {
        using var response = await _http.DeleteAsync(new Uri($"v1/transit/keys/{name}", UriKind.Relative), cancellationToken);
        response.EnsureSuccessStatusCode();
    }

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

    /// <summary>Writes an audit log to a file that the host can read. Only Vault accepts this through the API.</summary>
    public Task EnableFileAuditAsync(string path, CancellationToken cancellationToken) =>
        PostAsync("sys/audit/file", new { type = "file", options = new { file_path = path, mode = "0644" } }, cancellationToken);

    /// <summary>Creates a namespace inside the current one. Available in OpenBao and Vault Enterprise.</summary>
    public Task CreateNamespaceAsync(string name, CancellationToken cancellationToken) =>
        PostAsync($"sys/namespaces/{name}", new { }, cancellationToken);

    /// <summary>
    /// Enables AppRole and creates a role whose tokens cannot be renewed beyond <paramref name="ttl"/>.
    /// </summary>
    /// <returns>Role ID and login secret.</returns>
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

    /// <summary>Checks whether the server accepts the token.</summary>
    public async Task<bool> IsTokenValidAsync(string token, CancellationToken cancellationToken)
    {
        using var request = new HttpRequestMessage(HttpMethod.Get, new Uri("v1/auth/token/lookup-self", UriKind.Relative));
        request.Headers.Add("X-Vault-Token", token);

        // The root token header must not replace the token under check, so the request bypasses the shared headers.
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

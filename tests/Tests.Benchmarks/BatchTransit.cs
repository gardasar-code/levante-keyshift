using System.Buffers;
using System.Buffers.Text;
using System.Globalization;
using System.Net;
using System.Net.Http.Headers;
using System.Security.Cryptography;
using System.Text.Encodings.Web;
using System.Text.Json;

namespace Levante.Keyshift.Tests.Benchmarks;

/// <summary>
/// Prototype for the measurement only: sends <c>batch_input</c> to Transit. Any missing, extra or failed item fails the batch.
/// </summary>
internal sealed class BatchTransit(
    TransitServer server, HttpVersionPolicy versionPolicy = HttpVersionPolicy.RequestVersionOrHigher) : IDisposable
{
    private static readonly JsonWriterOptions WriterOptions = new() { Encoder = JavaScriptEncoder.UnsafeRelaxedJsonEscaping };

    private readonly HttpMessageInvoker _http = server.CreateHttp();
    private readonly string _token = File.ReadAllText(server.TokenFile).Trim();

    public delegate void ItemWriter(Utf8JsonWriter json, int index);

    public delegate void ItemReader(ReadOnlySpan<byte> value, int index);

    /// <summary>Sends one batch and passes the value of every item to <paramref name="read"/>, in the order of the request.</summary>
    /// <param name="operation">encrypt or decrypt.</param>
    /// <param name="count">Number of items.</param>
    /// <param name="write">Writes the properties of an item.</param>
    /// <param name="read">Reads the resulting <c>ciphertext</c> or <c>plaintext</c>.</param>
    public async Task SendAsync(string operation, int count, ItemWriter write, ItemReader read)
    {
        var request = CreateRequest(count, write);
        byte[]? body = null;
        try
        {
            using var message = new HttpRequestMessage(
                HttpMethod.Post, new Uri(server.Address, $"v1/transit/{operation}/{TransitServer.KeyName}"))
            {
                Content = new ReadOnlyMemoryContent(request.WrittenMemory),
                VersionPolicy = versionPolicy,
            };
            message.Content.Headers.ContentType = new MediaTypeHeaderValue("application/json");
            message.Headers.TryAddWithoutValidation("X-Vault-Token", _token);
            message.Headers.TryAddWithoutValidation("X-Vault-Request", "true");
            using var response = await _http.SendAsync(message, CancellationToken.None);
            if (response.StatusCode != HttpStatusCode.OK)
            {
                throw new InvalidOperationException($"The batch failed: {(int)response.StatusCode}.");
            }

            body = new byte[(int)(response.Content.Headers.ContentLength ?? (1024 + (512 * count))) + 1];
            await using var stream = await response.Content.ReadAsStreamAsync();
            var length = await stream.ReadAtLeastAsync(body, body.Length, throwOnEndOfStream: false);
            ReadResults(body.AsSpan(0, length), operation == "encrypt" ? "ciphertext"u8 : "plaintext"u8, count, read);
        }
        finally
        {
            request.Clear();
            CryptographicOperations.ZeroMemory(body);
        }
    }

    public void Dispose() => _http.Dispose();

    private static ArrayBufferWriter<byte> CreateRequest(int count, ItemWriter write)
    {
        // Large enough for every item, so growing leaves no copies of the keys.
        var request = new ArrayBufferWriter<byte>(4096 + (512 * count));
        using var json = new Utf8JsonWriter(request, WriterOptions);
        json.WriteStartObject();
        json.WriteStartArray("batch_input"u8);
        for (var i = 0; i < count; i++)
        {
            json.WriteStartObject();
            write(json, i);
            json.WriteString("reference"u8, i.ToString(CultureInfo.InvariantCulture));
            json.WriteEndObject();
        }

        json.WriteEndArray();
        json.WriteEndObject();
        return request;
    }

    private static void ReadResults(ReadOnlySpan<byte> body, ReadOnlySpan<byte> name, int count, ItemReader read)
    {
        var json = new Utf8JsonReader(body);
        while (json.Read() && !(json.TokenType == JsonTokenType.PropertyName && json.ValueTextEquals("batch_results"u8)))
        {
        }

        json.Read();
        var index = 0;
        while (json.Read() && json.TokenType == JsonTokenType.StartObject)
        {
            ReadOnlySpan<byte> value = default;
            var isValid = false;
            while (json.Read() && json.TokenType == JsonTokenType.PropertyName)
            {
                if (json.ValueTextEquals("error"u8))
                {
                    throw new InvalidOperationException("An item of the batch failed.");
                }

                var isValue = json.ValueTextEquals(name);
                var isReference = json.ValueTextEquals("reference"u8);
                json.Read();
                value = isValue ? json.ValueSpan : value;
                isValid |= isReference && Utf8Parser.TryParse(json.ValueSpan, out int reference, out _) && reference == index;
            }

            if (!isValid || value.IsEmpty || index == count)
            {
                throw new InvalidOperationException("Unexpected item in the batch.");
            }

            read(value, index++);
        }

        if (index != count)
        {
            throw new InvalidOperationException("The batch result is incomplete.");
        }
    }
}

/// <summary>
/// Collects exactly <paramref name="size"/> calls into one batch, so that the core does the same work as with single calls.
/// This works only when the caller starts whole groups of this size. It is not a design for the SDK.
/// </summary>
internal sealed class BatchProvider(string providerId, BatchTransit transit, int size) : IKeyWrappingProvider
{
    private readonly Lock _gate = new();
    private List<WrapCall> _wraps = new(size);
    private List<UnwrapCall> _unwraps = new(size);

    public string ProviderId => providerId;

    public ProviderCapabilities Capabilities => ProviderCapabilities.ContextBinding;

    public async Task<byte[]> WrapAsync(SecretKey dataKey, WrapContext context, CancellationToken cancellationToken = default)
    {
        var call = new WrapCall(dataKey, context.Binding);
        if (Add(ref _wraps, call) is { } batch)
        {
            await CompleteAsync(batch, transit.SendAsync(
                "encrypt",
                size,
                (json, i) =>
                {
                    batch[i].DataKey.Read(json, static (bytes, x) => x.WriteBase64String("plaintext"u8, bytes));
                    json.WriteBase64String("associated_data"u8, batch[i].Binding.Span);
                },
                (value, i) => batch[i].Wrapped = value.ToArray()));
        }

        await call.Task;
        return call.Wrapped;
    }

    public async Task UnwrapAsync(
        ReadOnlyMemory<byte> wrappedKey,
        SecretKey destination,
        WrapContext context,
        CancellationToken cancellationToken = default)
    {
        var call = new UnwrapCall(wrappedKey, destination, context.Binding);
        if (Add(ref _unwraps, call) is { } batch)
        {
            await CompleteAsync(batch, transit.SendAsync(
                "decrypt",
                size,
                (json, i) =>
                {
                    json.WriteString("ciphertext"u8, batch[i].WrappedKey.Span);
                    json.WriteBase64String("associated_data"u8, batch[i].Binding.Span);
                },
                (value, i) => Import(value, batch[i].Destination)));
        }

        await call.Task;
    }

    private static void Import(ReadOnlySpan<byte> value, SecretKey destination)
    {
        Span<byte> key = stackalloc byte[SecretKey.Size + 1];
        Base64.DecodeFromUtf8(value, key, out _, out var written);
        destination.Import(key[..written]);
        CryptographicOperations.ZeroMemory(key);
    }

    private static async Task CompleteAsync<T>(List<T> batch, Task request)
        where T : TaskCompletionSource
    {
        try
        {
            await request;
            batch.ForEach(static x => x.SetResult());
        }
        catch (Exception exception) when (exception is InvalidOperationException or HttpRequestException or ArgumentException)
        {
            batch.ForEach(x => x.SetException(exception));
        }
    }

    /// <returns>The batch, if this call completed it.</returns>
    private List<T>? Add<T>(ref List<T> pending, T call)
    {
        lock (_gate)
        {
            pending.Add(call);
            if (pending.Count < size)
            {
                return null;
            }

            var batch = pending;
            pending = new List<T>(size);
            return batch;
        }
    }

    private sealed class WrapCall(SecretKey dataKey, ReadOnlyMemory<byte> binding)
        : TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
    {
        public SecretKey DataKey => dataKey;

        public ReadOnlyMemory<byte> Binding => binding;

        public byte[] Wrapped { get; set; } = [];
    }

    private sealed class UnwrapCall(ReadOnlyMemory<byte> wrappedKey, SecretKey destination, ReadOnlyMemory<byte> binding)
        : TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously)
    {
        public ReadOnlyMemory<byte> WrappedKey => wrappedKey;

        public SecretKey Destination => destination;

        public ReadOnlyMemory<byte> Binding => binding;
    }
}

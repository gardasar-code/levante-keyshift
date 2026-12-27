using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Text;
using Levante.Keyshift;
using Levante.Keyshift.Vault;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using Microsoft.Extensions.Options;

// The application that native-aot.sh publishes with Native AOT and runs against real servers. Its settings come from
// appsettings.json and the command line. A lost setting makes a check fail, unless its value is equal to the default.
const string first = "vault-a";
const string second = "openbao-b";
var tenants = new[] { Guid.Parse("5b0f6d0e-6f3e-4b9c-9a51-2f6f3f0f7c11"), Guid.Parse("c2a4b1d8-0f0e-4a53-8f0b-7d1c9b8e6a22") };

Require(!RuntimeFeature.IsDynamicCodeSupported, "The application was not published with Native AOT.");

await RequireRefusalAsync("LKS5405", ("Providers:vault-a:TokenFile", ""));
await RequireRefusalAsync("LKS5407", ("Providers:vault-a:OperationTimeout", "00:10:00"));
await RequireRefusalAsync("LKS5408", ("Providers:openbao-b:MaxRetries", "11"));
await RequireRefusalAsync("LKS5416", ("Providers:vault-a:CertificateRevocationMode", "7"));
await RequireRefusalAsync("LKS5206", ("Keyshift:Policies:0:Write:ProviderId", second));
await RequireRefusalAsync("LKS5211", ("Keyshift:Policies:0:Tenants:Mode", "Any"));
await RequireRefusalAsync("LKS5219", ("Keyshift:Policies:0:Read:1:KeyId", "other-key"));
await RequireRefusalAsync("LKS5223", ("Keyshift:Policies:0:Indexes:0:KeyId", "profile-key"));
await RequireRefusalAsync("LKS5224", ("Providers:vault-a:Keys:2:TransitKeyName", "profile"));
await RequireRefusalAsync("LKS5217", ("Keyshift:Policies:0:Indexes:0:Key", "email-index"));
await RequireRefusalAsync("LKS5419", ("Providers:openbao-b:AllowInsecureHttp", "true"));
await RequireRefusalAsync("LKS5217", ("Keyshift:Policies:0:Tenant:Mode", "List"));
await RequireRefusalAsync("LKS5217", ("Keyshift:Policies:0:Tenants", "List"));
await RequireRefusalAsync("LKS5422", ("Providers:vault-a:OperationTimout", "00:00:30"));
await RequireRefusalAsync("LKS5422", ("Providers:vault-a:Keys:0", "profile-key"));
Console.WriteLine("1. Invalid settings are refused at startup.");

var builder = CreateBuilder();
using var host = builder.Build();
await host.StartAsync();
var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
var migrator = host.Services.GetRequiredService<IEnvelopeMigrator>();

var records = new List<EnvelopeBatchItem>();
for (var i = 0; i < 4; i++)
{
    records.Add(await WriteAsync(i));
}

Require(records.TrueForAll(static x => IsRoutedTo(x, first)), "The records were not written through the first provider.");
Require(records.TrueForAll(static x => IsFirstVersion(x)), "The key version was not read from a record.");
await CheckAsync(records);
const string text = "Привет, 👩‍🚀";
var fromText = await encryptor.EncryptStringAsync(text, records[0].Context);
Require(await encryptor.DecryptStringAsync(fromText, records[0].Context) == text, "The string read does not match the string written.");
Console.WriteLine($"2. {records.Count} records written through {first}, read one by one and as a batch.");

var written = await encryptor.EncryptBatchAsync([.. records.Select((x, i) => new EncryptBatchItem(CreateData(i), x.Context))]);
Require(written.All(static x => x.IsSuccess), "A record of the batch was not written.");
await CheckAsync([.. written.Select((x, i) => records[i] with { Envelope = x.Envelope!.Value })]);

await RequireErrorAsync(
    KeyshiftErrorCode.PolicyViolation, () => encryptor.EncryptAsync(new byte[1], CreateContext(Guid.NewGuid(), 0)));
await RequireErrorAsync(
    KeyshiftErrorCode.PolicyViolation, () => encryptor.EncryptAsync(new byte[1025], CreateContext(tenants[0], 0)));
Console.WriteLine("3. A tenant outside the list and data above the limit are refused.");

// The second provider is read-only in appsettings.json: the first reload must be rejected, the second one applied.
Reload(("Keyshift:Policies:0:Write:ProviderId", second));
Require(IsRoutedTo(await WriteAsync(4), first), "A write route to a read-only provider was applied.");
Reload(($"Keyshift:Providers:{second}:Mode", "ReadWrite"));
Require(IsRoutedTo(await WriteAsync(4), second), "The new write route was not applied.");
await CheckAsync(records);
Console.WriteLine($"4. Write route switched to {second} without a restart.");

var single = await migrator.MigrateAsync(records[0].Envelope, records[0].Context);
Require(single.Action == MigrationAction.Rewrapped, "The record was not migrated.");
var migrated = new List<EnvelopeBatchItem> { new(single.Envelope, records[0].Context) };
var results = await migrator.MigrateBatchAsync(records[1..]);
for (var i = 0; i < results.Count; i++)
{
    Require(results[i].Result is { Action: MigrationAction.Rewrapped }, "A record of the batch was not migrated.");
    migrated.Add(new EnvelopeBatchItem(results[i].Result!.Value.Envelope, records[i + 1].Context));
}

Require(migrated.TrueForAll(static x => IsRoutedTo(x, second)), "The records did not move to the second provider.");
await CheckAsync(migrated);
var repeated = await migrator.MigrateAsync(single.Envelope, records[0].Context);
Require(repeated.Action == MigrationAction.Unchanged, "A repeated migration changed the record.");
Console.WriteLine($"5. {migrated.Count} records migrated to {second} and read.");

var indexer = host.Services.GetRequiredService<ISearchIndexer>();
foreach (var name in (string[])["v1", "v2"])
{
    var index = await indexer.ComputeStringAsync("user@example.invalid", CreateIndexContext(tenants[0], name));
    var indexes = await indexer.ComputeBatchAsync(
    [
        new SearchIndexItem(Encoding.UTF8.GetBytes("user@example.invalid"), CreateIndexContext(tenants[0], name)),
        new SearchIndexItem(Encoding.UTF8.GetBytes("user@example.invalid"), CreateIndexContext(tenants[1], name)),
    ]);
    Require(index.Length == 32 && indexes[0].Index is { } same && same.Span.SequenceEqual(index), "Equal values gave different indexes.");
    Require(indexes[1].Index is { } other && !other.Span.SequenceEqual(index), "Two tenants have the same index.");
}

await RequireErrorAsync(
    KeyshiftErrorCode.PolicyViolation, () => indexer.ComputeAsync(new byte[1], CreateIndexContext(Guid.NewGuid(), "v1")));
Console.WriteLine($"6. Search indexes calculated by {first} and {second}.");

await host.StopAsync();
Console.WriteLine($"Native AOT works: {RuntimeInformation.FrameworkDescription}, {RuntimeInformation.RuntimeIdentifier}.");

HostApplicationBuilder CreateBuilder(params (string Key, string Value)[] changes)
{
    var result = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
    {
        Args = args,
        ContentRootPath = AppContext.BaseDirectory,
    });
    result.Configuration.AddInMemoryCollection(changes.ToDictionary(static x => x.Key, static x => (string?)x.Value));
    result.Services.AddKeyshift(result.Configuration.GetSection("Keyshift"));
    foreach (var provider in (string[])[first, second])
    {
        result.Services.AddKeyshiftVaultTransit(provider, result.Configuration.GetSection($"Providers:{provider}"));
    }

    return result;
}

void Reload((string Key, string Value) change)
{
    builder.Configuration[change.Key] = change.Value;
    ((IConfigurationRoot)builder.Configuration).Reload();
}

EncryptionContext CreateContext(Guid tenant, int index) => EncryptionContext.Create(tenant, "profile.email", $"profile-{index}");

SearchIndexContext CreateIndexContext(Guid tenant, string name) => SearchIndexContext.Create(tenant, "profile.email", name);

async Task<EnvelopeBatchItem> WriteAsync(int index)
{
    var context = CreateContext(tenants[index % tenants.Length], index);
    return new EnvelopeBatchItem(await encryptor.EncryptAsync(CreateData(index), context), context);
}

async Task CheckAsync(List<EnvelopeBatchItem> items)
{
    using var batch = await encryptor.DecryptBatchAsync(items);
    Require(batch.Count == items.Count, "The batch lost a record.");
    for (var i = 0; i < items.Count; i++)
    {
        using var data = await encryptor.DecryptAsync(items[i].Envelope, items[i].Context);
        Require(data.Span.SequenceEqual(CreateData(i)), "The data read does not match the data written.");
        Require(
            batch[i].Plaintext is { } plaintext && plaintext.Span.SequenceEqual(CreateData(i)),
            $"A record of the batch was not read: {batch[i].Error?.Code}.");
    }
}

async Task RequireRefusalAsync(string code, (string Key, string Value) change)
{
    using var refused = CreateBuilder(change).Build();
    try
    {
        await refused.StartAsync();
    }
    catch (OptionsValidationException exception) when (exception.Message.Contains(code, StringComparison.Ordinal))
    {
        return;
    }

    throw new InvalidOperationException($"The host started with a setting that must be refused with {code}.");
}

static async Task RequireErrorAsync(KeyshiftErrorCode code, Func<Task> action)
{
    try
    {
        await action();
    }
    catch (KeyshiftException exception) when (exception.Code == code)
    {
        return;
    }

    throw new InvalidOperationException($"The operation did not fail with {code}.");
}

static byte[] CreateData(int index) => Encoding.UTF8.GetBytes($"user-{index}@example.invalid");

// The names of the route are stored in the envelope as plain text.
static bool IsRoutedTo(EnvelopeBatchItem item, string provider) =>
    item.Envelope.Span.IndexOf(Encoding.UTF8.GetBytes(provider)) >= 0;

static bool IsFirstVersion(EnvelopeBatchItem item) =>
    VaultTransitCiphertext.TryReadUnverifiedKeyVersion(EnvelopeFormat.ReadUnverifiedWrappedKey(item.Envelope.Span), out var version)
    && version == 1;

static void Require(bool condition, string error)
{
    if (!condition)
    {
        throw new InvalidOperationException(error);
    }
}

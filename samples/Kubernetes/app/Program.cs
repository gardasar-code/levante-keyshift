using Levante.Keyshift;
using Microsoft.Extensions.Configuration;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;

// Encrypts and decrypts one value every two seconds and prints the result, until the pod is stopped.
// The address, the token file and the CA file come from the environment variables of the Deployment.
var builder = Host.CreateApplicationBuilder(new HostApplicationBuilderSettings
{
    Args = args,
    ContentRootPath = AppContext.BaseDirectory,
});
builder.Services.AddKeyshift(builder.Configuration.GetSection("Keyshift"));
builder.Services.AddKeyshiftVaultTransit("vault-a", builder.Configuration.GetSection("Providers:vault-a"));

using var host = builder.Build();
await host.StartAsync();

var ct = host.Services.GetRequiredService<IHostApplicationLifetime>().ApplicationStopping;
var encryptor = host.Services.GetRequiredService<IEnvelopeEncryptor>();
var context = EncryptionContext.Create(Guid.NewGuid(), "profile.email", "profile-1");
var expected = "user@example.invalid"u8.ToArray();

try
{
    using var timer = new PeriodicTimer(TimeSpan.FromSeconds(2));
    do
    {
        try
        {
            var envelope = await encryptor.EncryptAsync(expected, context, ct);
            using var actual = await encryptor.DecryptAsync(envelope, context, ct);
            Console.WriteLine(actual.Span.SequenceEqual(expected) ? "OK" : "FAILED: the data read does not match.");
        }
        catch (KeyshiftException exception)
        {
            Console.WriteLine($"FAILED: LKS{(int)exception.Code} {exception.Code}");
        }
    }
    while (await timer.WaitForNextTickAsync(ct));
}
catch (OperationCanceledException) when (ct.IsCancellationRequested)
{
    // The pod is being stopped.
}

await host.StopAsync(CancellationToken.None);

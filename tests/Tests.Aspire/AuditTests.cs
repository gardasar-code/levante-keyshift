using System.Diagnostics;
using System.Text.Json;
using Levante.Keyshift.Diagnostics;

namespace Levante.Keyshift.Tests.Aspire;

/// <summary>The identifier from the SDK span leads to the entry in the KMS audit log.</summary>
public sealed class AuditTests(StandFixture stand)
{
    private static CancellationToken Ct => TestContext.Current.CancellationToken;

    [Theory]
    [InlineData("vault")]
    [InlineData("openbao")]
    public async Task Should_Find_Audit_Entry_When_Identifier_Is_Taken_From_Span(string server)
    {
        var name = StandFixture.GetAuditedName(server);
        using var role = await TransitRole.CreateAsync(stand, name, Ct);
        await using var host = new KeyshiftHost(("kms", role.Configure));
        using var application = new Activity("request").Start();
        var spans = new List<Activity>();
        using var listener = new ActivityListener
        {
            ShouldListenTo = static x => x.Name == KeyshiftDiagnostics.ActivitySourceName,
            Sample = static (ref _) => ActivitySamplingResult.AllDataAndRecorded,
            ActivityStopped = x =>
            {
                // Listeners are process-wide, so spans of parallel tests come here too.
                if (x.TraceId == application.TraceId)
                {
                    spans.Add(x);
                }
            },
        };
        ActivitySource.AddActivityListener(listener);

        var envelope = await host.Encryptor.EncryptAsync(new byte[] { 1, 2, 3 }, KeyshiftHost.Context, Ct);
        await host.ReadAsync(envelope, Ct);

        Assert.Equal(["keyshift.encrypt", "keyshift.decrypt"], spans.Select(static x => x.OperationName));
        foreach (var (span, operation) in spans.Zip(["encrypt", "decrypt"]))
        {
            var response = Assert.Single(span.Events);
            var requestId = (string)response.Tags.Single(static x => x.Key == "keyshift.vault.request_id").Value!;

            Assert.Equal($"transit/{operation}/{role.KeyName}", await FindPathAsync(stand.GetAuditLogFile(name), requestId));
        }
    }

    /// <summary>Path of the request with this identifier. The rest of the entry must not get into test output.</summary>
    private static async Task<string?> FindPathAsync(string file, string requestId)
    {
        // The server records the response before it answers, but a shared directory may show the change later.
        for (var attempt = 0; attempt < 50; attempt++)
        {
            await using var stream = new FileStream(file, FileMode.Open, FileAccess.Read, FileShare.ReadWrite);
            using var reader = new StreamReader(stream);
            while (await reader.ReadLineAsync(Ct) is { } line)
            {
                if (line.Contains(requestId, StringComparison.Ordinal) && line.EndsWith('}'))
                {
                    using var entry = JsonDocument.Parse(line);
                    var request = entry.RootElement.GetProperty("request");
                    if (entry.RootElement.GetProperty("type").GetString() == "response"
                        && request.GetProperty("id").GetString() == requestId)
                    {
                        return request.GetProperty("path").GetString();
                    }
                }
            }

            await Task.Delay(TimeSpan.FromMilliseconds(100), Ct);
        }

        return null;
    }
}

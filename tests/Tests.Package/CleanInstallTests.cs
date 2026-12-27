using System.Security.Cryptography;

namespace Levante.Keyshift.Tests.Package;

public sealed class CleanInstallTests : IDisposable
{
    private readonly DirectoryInfo _directory = Directory.CreateTempSubdirectory("keyshift-install-");

    public void Dispose() => _directory.Delete(recursive: true);

    [Theory]
    [Trait("Acceptance", "T17")]
    [InlineData("net10.0", "10.0.16")]
    [InlineData("net11.0", "11.0.1")]
    public async Task Should_Read_Old_Record_When_Process_Is_Restarted(string framework, string extensionsVersion)
    {
        var ct = TestContext.Current.CancellationToken;
        await WriteFeedAsync();
        await WriteAsync("Consumer.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>{framework}</TargetFramework>
                <ImplicitUsings>enable</ImplicitUsings>
                <Nullable>enable</Nullable>
                <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Levante.Keyshift" Version="{PackageFeed.Version}" />
                <PackageReference Include="Levante.Keyshift.Vault" Version="{PackageFeed.Version}" />
                <PackageReference Include="Levante.Keyshift.Vault.StrictTls" Version="{PackageFeed.Version}" />
                <PackageReference Include="Levante.Keyshift.EntityFrameworkCore" Version="{PackageFeed.Version}" />
                <PackageReference Include="Levante.Keyshift.Testing" Version="{PackageFeed.Version}" />
                <PackageReference Include="Microsoft.Extensions.DependencyInjection" Version="{extensionsVersion}" />
              </ItemGroup>
            </Project>
            """);
        await WriteAsync("Program.cs", """
            using System.Text;
            using Levante.Keyshift;
            using Levante.Keyshift.Testing;
            using Levante.Keyshift.Vault.StrictTls;
            using Microsoft.Extensions.DependencyInjection;

            // The "KMS" key comes from outside and outlives the process; the SDK itself keeps no state.
            var kms = new InMemoryKeyWrappingProvider("kms").AddKey("key", File.ReadAllBytes("kms.bin"));
            var services = new ServiceCollection().AddSingleton<IKeyWrappingProvider>(kms).AddKeyshift(options =>
                options.Policies.Add(new PolicyOptions
                {
                    Purpose = "profile.email",
                    Write = new RouteOptions { ProviderId = "kms", KeyId = "key" },
                }));
            if (args[0] == "never")
            {
                services.AddKeyshiftVaultTransit("vault", static _ => { });
            #pragma warning disable LKS9001
                services.AddKeyshiftVaultTransit("strict", static _ => { }, VaultTlsMode.RequireX25519MLKEM768);
            #pragma warning restore LKS9001
            #pragma warning disable LKS9002
                services.AddKeyshiftEntityFrameworkCore();
            #pragma warning restore LKS9002
            }

            using var provider = services.BuildServiceProvider();
            var encryptor = provider.GetRequiredService<IEnvelopeEncryptor>();
            var context = EncryptionContext.Create(Guid.Parse("00112233-4455-6677-8899-aabbccddeeff"), "profile.email", "1");
            if (args[0] == "write")
            {
                File.WriteAllBytes("record.bin", await encryptor.EncryptAsync(Encoding.UTF8.GetBytes(args[1]), context));
                return;
            }

            using var plaintext = await encryptor.DecryptAsync(File.ReadAllBytes("record.bin"), context);
            Console.Write(Encoding.UTF8.GetString(plaintext.Span));
            """);
        await File.WriteAllBytesAsync(Path.Combine(_directory.FullName, "kms.bin"), RandomNumberGenerator.GetBytes(32), ct);
        await PackageFeed.RunAsync(_directory.FullName, ct, "build", "-c", "Release", "-o", "out");

        await PackageFeed.RunAsync(_directory.FullName, ct, "out/Consumer.dll", "write", "old-value");
        var output = await PackageFeed.RunAsync(_directory.FullName, ct, "out/Consumer.dll", "read");

        Assert.Equal("old-value", output);
    }

    /// <summary>
    /// The generator reads every property of the options. One marked as experimental would break the build of an application that binds
    /// them itself, even if it uses nothing experimental.
    /// </summary>
    [Theory]
    [InlineData("net10.0", "10.0.16")]
    [InlineData("net11.0", "11.0.1")]
    public async Task Should_Compile_When_Application_Binds_Options_With_Generator(string framework, string extensionsVersion)
    {
        var ct = TestContext.Current.CancellationToken;
        await WriteFeedAsync();
        await WriteAsync("Consumer.csproj", $"""
            <Project Sdk="Microsoft.NET.Sdk">
              <PropertyGroup>
                <OutputType>Exe</OutputType>
                <TargetFramework>{framework}</TargetFramework>
                <Nullable>enable</Nullable>
                <TreatWarningsAsErrors>true</TreatWarningsAsErrors>
                <EnableConfigurationBindingGenerator>true</EnableConfigurationBindingGenerator>
              </PropertyGroup>
              <ItemGroup>
                <PackageReference Include="Levante.Keyshift" Version="{PackageFeed.Version}" />
                <PackageReference Include="Levante.Keyshift.Vault" Version="{PackageFeed.Version}" />
                <PackageReference Include="Microsoft.Extensions.Configuration" Version="{extensionsVersion}" />
                <PackageReference Include="Microsoft.Extensions.Configuration.Binder" Version="{extensionsVersion}" />
              </ItemGroup>
            </Project>
            """);
        await WriteAsync("Program.cs", """
            using System;
            using System.Collections.Generic;
            using Levante.Keyshift;
            using Levante.Keyshift.Vault;
            using Microsoft.Extensions.Configuration;

            var configuration = new ConfigurationBuilder()
                .AddInMemoryCollection(new Dictionary<string, string?> { ["Policies:0:Purpose"] = "profile.email", ["Mount"] = "kms" })
                .Build();
            var options = new KeyshiftOptions();
            configuration.Bind(options);
            var vault = new VaultTransitOptions();
            configuration.Bind(vault);
            Console.Write($"{options.Policies[0].Purpose} {vault.Mount}");
            """);

        await PackageFeed.RunAsync(_directory.FullName, ct, "build", "-c", "Release", "-o", "out");
        var output = await PackageFeed.RunAsync(_directory.FullName, ct, "out/Consumer.dll");

        Assert.Equal("profile.email kms", output);
    }

    private async Task WriteFeedAsync() =>
        await WriteAsync("nuget.config", $"""
            <configuration>
              <packageSources>
                <clear />
                <add key="local" value="{PackageFeed.Directory}" />
                <add key="nuget.org" value="https://api.nuget.org/v3/index.json" />
              </packageSources>
              <packageSourceMapping>
                <packageSource key="local"><package pattern="Levante.*" /></packageSource>
                <packageSource key="nuget.org"><package pattern="*" /></packageSource>
              </packageSourceMapping>
            </configuration>
            """);

    private Task WriteAsync(string name, string content) =>
        File.WriteAllTextAsync(Path.Combine(_directory.FullName, name), content, TestContext.Current.CancellationToken);
}

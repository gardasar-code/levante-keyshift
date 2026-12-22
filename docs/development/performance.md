[Русский](performance.ru.md) | **English**

# Performance

Measured on 21 December 2026: Apple M5 Max, 18 cores, macOS 27.2, .NET 10.0.16. The machine was also busy with other
processes (load average around 12), so these numbers are **a guideline, not a guarantee**.

## Core without network

In-memory KMS, `--job short`, 3 iterations. For some rows the error is comparable to the value itself.

| Operation | 256 B | 4 KiB | 64 KiB | Allocated at 64 KiB |
|---|---:|---:|---:|---:|
| AES-256-GCM without the SDK | 1.1 µs | 2.7 µs | 11.9 µs | 0 |
| `EncryptAsync` | 4.2 µs | 5.6 µs | 17.2 µs | 66,936 B |
| `EncryptAsync` into `IBufferWriter` | 3.9 µs | 4.4 µs | 14.5 µs | 1,264 B |
| `DecryptAsync` | 3.0 µs | 4.2 µs | 17.4 µs | 66,568 B |

In a production system the time is dominated not by the core but by the KMS call.

## With a real Vault

HashiCorp Vault 2.2.2 in development mode: a container on the same machine, in-memory storage, no TLS, no audit and no
network latency. Warm-up 0.5 s, measurement 2 s per row. With a production server the numbers will be worse.

| Operation | Size | Threads | Ops/s | p50, ms | p95, ms | p99, ms | Errors |
|---|---:|---:|---:|---:|---:|---:|---:|
| write | 256 | 1 | 3330 | 0.22 | 0.62 | 1.33 | 0 |
| read | 256 | 1 | 3452 | 0.21 | 0.60 | 1.20 | 0 |
| write | 256 | 16 | 16815 | 0.63 | 3.24 | 5.44 | 0 |
| read | 256 | 16 | 17272 | 0.64 | 2.70 | 5.11 | 0 |
| write | 256 | 64 | 18835 | 1.41 | 8.03 | 12.25 | 0 |
| read | 256 | 64 | 22787 | 1.53 | 5.81 | 7.88 | 0 |
| write | 4096 | 1 | 3004 | 0.24 | 0.69 | 1.20 | 0 |
| read | 4096 | 1 | 2721 | 0.26 | 0.84 | 1.49 | 0 |
| write | 4096 | 16 | 18616 | 0.64 | 2.42 | 4.77 | 0 |
| read | 4096 | 16 | 19256 | 0.59 | 2.49 | 4.78 | 0 |
| write | 4096 | 64 | 27075 | 1.15 | 5.49 | 8.16 | 0 |
| read | 4096 | 64 | 27569 | 1.12 | 5.22 | 7.42 | 0 |
| write | 65536 | 1 | 4091 | 0.19 | 0.47 | 0.82 | 0 |
| read | 65536 | 1 | 4023 | 0.20 | 0.45 | 0.81 | 0 |
| write | 65536 | 16 | 18836 | 0.64 | 2.33 | 4.56 | 0 |
| read | 65536 | 16 | 14549 | 0.83 | 3.00 | 5.39 | 0 |
| write | 65536 | 64 | 17305 | 1.68 | 6.21 | 9.83 | 0 |
| read | 65536 | 64 | 14924 | 2.34 | 7.75 | 15.26 | 0 |
| 1000 reads + 1000 writes/s | 4096 | stream | 2000 | 1.98 | 11.70 | 20.36 | 0 |

The last row is an open model: 2000 operations per second for 5 s, latency measured from the scheduled start.
This rate was sustained with no errors. The server saturation point was **not found**: concurrency is limited by `MaxConcurrency = 64`.

## Reproduce

```bash
dotnet build Levante.Keyshift.slnx -c Release
```

```bash
cd tests/Tests.Benchmarks && dotnet bin/Release/net10.0/Tests.Benchmarks.dll --filter '*' --job short
```

For the second measurement, start the test environment and take the `vault` address from the Aspire dashboard:

```bash
dotnet tests/Tests.Benchmarks/bin/Release/net10.0/Tests.Benchmarks.dll load http://127.0.0.1:PORT samples/Samples.AppHost/.run/vault/app.token
```

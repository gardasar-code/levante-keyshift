[Русский](performance.ru.md) | **English**

# Performance

Measured on 23 December 2026: Apple M5 Max, 18 cores, macOS 27.2.1, .NET 10.0.16 and 11.0.1. The machine was also busy with other
processes (load average 5–15), so these numbers are **a guideline, not a guarantee**. Every number is the median of four passes;
the frameworks took turns. Raw results with the conditions of every pass: [core](../../tests/Tests.Benchmarks/results/2026-12-23-core.txt),
[Transit](../../tests/Tests.Benchmarks/results/2026-12-23-load.txt).

No difference between .NET 10 and .NET 11 is larger than the spread between passes of the same framework.

## Core without network

In-memory KMS, `--job short`, 3 iterations. Time in µs, .NET 10 / .NET 11. Single passes differ by up to several times.

| Operation | 256 B | 4 KiB | 64 KiB | Allocated at 64 KiB, B |
|---|---:|---:|---:|---:|
| AES-256-GCM without the SDK | 1.0 / 1.1 | 1.7 / 1.5 | 13.3 / 9.2 | 0 / 0 |
| `EncryptAsync` | 3.7 / 4.1 | 4.4 / 4.8 | 15.9 / 14.3 | 66,936 / 66,912 |
| `EncryptAsync` into `IBufferWriter` | 4.2 / 4.5 | 4.3 / 4.6 | 16.4 / 13.6 | 1,264 / 1,240 |
| `DecryptAsync` | 3.1 / 3.8 | 3.8 / 4.3 | 14.1 / 16.2 | 66,568 / 66,552 |

In a production system the time is dominated not by the core but by the KMS call.

Allocated bytes do not depend on the load of the machine, so CI checks them: `CoreAllocationTests` fails when an operation needs
more memory than its limit. Time is compared only by hand, on one machine.

## With a real Vault

HashiCorp Vault 2.2.2 in development mode: a container on the same machine, in-memory storage, TLS, no audit and no
network latency. Warm-up 0.5 s, measurement 2 s per row. With a production server the numbers will be worse.

| Operation | Size | Threads | Ops/s, .NET 10 | Ops/s, .NET 11 | p50, ms, .NET 10 | p50, ms, .NET 11 | p99, ms, .NET 10 | p99, ms, .NET 11 |
|---|---:|---:|---:|---:|---:|---:|---:|---:|
| write | 256 | 1 | 3,350 | 3,530 | 0.26 | 0.25 | 0.9 | 0.8 |
| read | 256 | 1 | 4,190 | 3,960 | 0.21 | 0.23 | 0.6 | 0.7 |
| write | 256 | 16 | 11,600 | 12,000 | 1.17 | 1.16 | 5.6 | 5.0 |
| read | 256 | 16 | 11,900 | 11,700 | 1.17 | 1.19 | 5.1 | 4.9 |
| write | 256 | 64 | 13,800 | 13,700 | 4.16 | 4.17 | 11.1 | 11.4 |
| read | 256 | 64 | 14,000 | 14,000 | 4.10 | 4.02 | 11.3 | 11.3 |
| write | 4096 | 1 | 4,300 | 4,240 | 0.21 | 0.21 | 0.6 | 0.7 |
| read | 4096 | 1 | 4,200 | 4,020 | 0.21 | 0.22 | 0.7 | 0.8 |
| write | 4096 | 16 | 11,600 | 11,400 | 1.18 | 1.21 | 5.1 | 5.2 |
| read | 4096 | 16 | 11,800 | 11,700 | 1.17 | 1.21 | 5.1 | 4.9 |
| write | 4096 | 64 | 13,900 | 14,000 | 4.15 | 4.08 | 11.2 | 10.9 |
| read | 4096 | 64 | 13,500 | 13,400 | 4.21 | 4.20 | 11.8 | 12.1 |
| write | 65536 | 1 | 3,870 | 4,030 | 0.23 | 0.21 | 0.7 | 0.8 |
| read | 65536 | 1 | 3,800 | 3,400 | 0.23 | 0.25 | 0.8 | 0.9 |
| write | 65536 | 16 | 11,600 | 10,300 | 1.19 | 1.35 | 5.1 | 5.3 |
| read | 65536 | 16 | 11,700 | 10,300 | 1.20 | 1.34 | 4.9 | 5.3 |
| write | 65536 | 64 | 13,900 | 12,800 | 4.11 | 4.46 | 11.7 | 12.2 |
| read | 65536 | 64 | 14,000 | 12,900 | 4.13 | 4.51 | 10.7 | 12.1 |
| 1000 reads + 1000 writes/s | 4096 | stream | 2,000 | 2,000 | 1.74 | 1.77 | 5.5 | 27.5 |

The last row is an open model: 2000 operations per second for 5 s, latency measured from the scheduled start. In one of the four
passes on .NET 11, 8 of 10,000 operations of this row failed. All other rows and passes had no errors.
The codes were not recorded in that pass. The likely cause is a short stall: at this rate about 160 ms fill `MaxConcurrency` and
`MaxQueueLength` (64 + 256 operations), and the adapter rejects the rest with `LKS4001`. In a separate check, pausing the server for
0.25 s gave about 300 such errors and no others; without the pause there were none.

Over TLS the adapter uses HTTP/2 and sends all calls through one connection. The rate stops growing at about 14,000 calls per second,
although `MaxConcurrency` is 64. The server saturation point was **not found**.

## Reproduce

```bash
dotnet build Levante.Keyshift.slnx -c Release
```

`passes.sh` alternates the frameworks and prints the conditions with every pass. With `MAX_LOAD` it waits until the load average is
lower than that. The core:

```bash
MAX_LOAD=15 tests/Tests.Benchmarks/passes.sh 4 --filter '*' --job short --inProcess
```

`--inProcess` is needed because BenchmarkDotNet 0.15.8 cannot start a `net11.0` process itself.

For Transit, start the stand (Docker is required) and leave it running:

```bash
dotnet run --project samples/Samples.AppHost
```

In another terminal:

```bash
port() { docker ps --format '{{.Names}} {{.Ports}}' | sed -nE "s/^$1-[a-z]+ .*127.0.0.1:([0-9]+)->8300.*/\1/p"; }
run=samples/Samples.AppHost/.run
MAX_LOAD=15 tests/Tests.Benchmarks/passes.sh 4 load https://127.0.0.1:$(port vault) $run/vault/app.token $run/ca.crt
```

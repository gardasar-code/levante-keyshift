[Русский](performance.ru.md) | **English**

# Performance

Measured on 23 December 2026: Apple M5 Max, 18 cores, macOS 27.2.1, .NET 10.0.16 and 11.0.1. The machine was also busy with other
processes (load average 5–15), so these numbers are **a guideline, not a guarantee**. Unless stated otherwise, every number is the median of four passes;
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

## One batch or many calls

Reading a record takes one KMS call, moving it to another KMS takes three: unwrap, wrap, and unwrap to verify. Transit can also take
many records in one request (`batch_input`). **The SDK does not do this.** A prototype in `Tests.Benchmarks` shows what it would give.
[Raw results](../../tests/Tests.Benchmarks/results/2026-12-23-batch.txt).

- A caller has a group of records and waits for all of them before the next group. The prototype sends one request per step for the
  group. The SDK makes a separate call for each record, up to 64 at once for all callers.
- Both sides use the same core, TLS, HTTP/2 and connection settings, and records of 4 KiB. The source is OpenBao 2.7.4, the target is
  Vault 2.2.2. Reading uses Vault.
- The delay is added to the network of the servers and does not limit throughput. The header shows the measured round trip.
- The median of six passes: three on .NET 10 and three on .NET 11. No stable difference between the frameworks was seen. Load average
  9–30. In some rows single passes differ by up to three times or more, so treat a gain below ×1.5 as no difference.

**Reading, records per second**

| Records in a group | Callers | 0.2 ms, single | 0.2 ms, batch | 3 ms, single | 3 ms, batch | 12 ms, single | 12 ms, batch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 2,900 | 3,300 (×1.2) | 310 | 330 (×1.1) | 84 | 83 (×1.0) |
| 1 | 8 | 8,800 | 8,600 (×1.0) | 2,400 | 2,300 (×0.9) | 630 | 640 (×1.0) |
| 8 | 1 | 7,900 | 21,000 (×2.6) | 2,000 | 2,300 (×1.1) | 600 | 580 (×1.0) |
| 8 | 8 | 14,000 | 58,000 (×4.3) | 7,500 | 15,000 (×2.0) | 4,200 | 4,900 (×1.2) |
| 32 | 1 | 12,000 | 63,000 (×5.3) | 4,300 | 9,800 (×2.3) | 1,900 | 2,500 (×1.3) |
| 32 | 8 | 13,000 | 130,000 (×10) | 13,000 | 67,000 (×5.3) | 4,800 | 19,000 (×4.0) |
| 128 | 1 | 13,000 | 100,000 (×7.5) | 9,700 | 28,000 (×2.9) | 3,900 | 9,200 (×2.3) |
| 128 | 8 | 13,000 | 200,000 (×16) | 11,000 | 150,000 (×14) | 4,800 | 57,000 (×12) |

**Moving to another KMS, records per second**

| Records in a group | Callers | 0.2 ms, single | 0.2 ms, batch | 3 ms, single | 3 ms, batch | 12 ms, single | 12 ms, batch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 1,100 | 1,200 (×1.1) | 97 | 100 (×1.0) | 27 | 28 (×1.0) |
| 1 | 8 | 3,400 | 3,500 (×1.0) | 780 | 690 (×0.9) | 210 | 210 (×1.0) |
| 8 | 1 | 2,900 | 6,500 (×2.3) | 630 | 740 (×1.2) | 200 | 200 (×1.0) |
| 8 | 8 | 6,000 | 23,000 (×3.8) | 4,000 | 6,200 (×1.6) | 1,500 | 1,600 (×1.1) |
| 32 | 1 | 4,600 | 19,000 (×4.1) | 1,900 | 2,600 (×1.4) | 730 | 820 (×1.1) |
| 32 | 8 | 6,300 | 54,000 (×8.7) | 4,000 | 22,000 (×5.6) | 1,600 | 6,500 (×4.0) |
| 128 | 1 | 5,600 | 38,000 (×6.8) | 3,900 | 8,800 (×2.3) | 1,400 | 3,200 (×2.2) |
| 128 | 8 | 6,300 | 75,000 (×12) | 5,100 | 57,000 (×11) | 1,700 | 23,000 (×13) |

Requests and memory of the client do not depend on the delay:

| Records in a group | Requests per record: reading | Requests per record: moving | KiB per record: reading | KiB per record: moving |
|---:|---:|---:|---:|---:|
| Single calls | 1 | 3 | 13 | 34 |
| 1 | 1 | 3 | 17 | 44 |
| 8 | 0.125 | 0.375 | 7.6 | 18 |
| 32 | 0.031 | 0.094 | 6.6 | 16 |
| 128 | 0.008 | 0.023 | 6.8 | 16 |

What limits the single calls, 8 callers with 128 records each, records per second:

| Calls | Reading, 0.2 ms | Reading, 3 ms | Reading, 12 ms | Moving, 0.2 ms | Moving, 3 ms | Moving, 12 ms |
|---|---:|---:|---:|---:|---:|---:|
| SDK, up to 64 calls at once (the default) | 13,000 | 11,000 | 4,800 | 6,300 | 5,100 | 1,700 |
| SDK, `MaxConcurrency = 256` | 14,000 | 13,000 | 9,700 | 6,200 | 5,400 | 5,500 |
| Prototype, up to 64 calls over HTTP/1.1, a connection for each | 27,000 | 23,000 | 4,200 | 9,700 | 5,200 | 1,600 |
| Prototype, batches | 200,000 | 150,000 | 57,000 | 75,000 | 57,000 | 23,000 |

- With a short round trip, the limit is the single HTTP/2 connection: raising `MaxConcurrency` gives nothing, separate connections give
  about twice as much for reading.
- With a long round trip, the limit is `MaxConcurrency`: 64 calls per round trip. Raising it to 256 gives 2–3 times more without batches.

**Reading.** For one record there is no gain. With the same 64 records in progress (8 callers with 8 records) a batch is 4.3 times faster
at 0.2 ms, 2 times at 3 ms and about the same at 12 ms. For 8 callers the gain is 4–10 times with 32 records
and 12–16 times with 128; for one caller at 12 ms it is 1.3 and 2.3 times. Then a batch also has more records in progress than 64 single calls can have.
Memory per record is halved from 8 records on.

**Moving to another KMS.** The picture is the same: no gain for one record; for 8 callers with 8 records 3.8, 1.6 and 1.1 times; 4–9 times
with 32 records, 11–13 times with 128. One caller at 12 ms gains 1.1 and 2.2 times. For scale: at 12 ms a million records take about 10 minutes with single calls, 3 minutes with
`MaxConcurrency = 256` and 45 seconds in batches of 128, if the KMS is the only limit.

Not measured: a server with storage and an audit log, other clients on the same server, and batches where some records fail.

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

Batches, with the same `port` and `run`. The delay is added inside the network of the servers, here 10 ms:

```bash
delay() {
  for server in $(docker ps --format '{{.Names}} {{.Ports}}' | sed -nE 's/^((vault|openbao)-[a-z]+) .*->8300.*/\1/p'); do
    docker run --rm --network "container:$server" --cap-add NET_ADMIN alpine \
      sh -c "apk add -q iproute2-tc && tc qdisc replace dev eth0 root netem delay $1 limit 100000"
  done
}
delay 10ms   # 0ms removes the delay
MAX_LOAD=15 tests/Tests.Benchmarks/passes.sh 3 batch \
  https://127.0.0.1:$(port openbao) $run/openbao/app.token https://127.0.0.1:$(port vault) $run/vault/app.token $run/ca.crt
```

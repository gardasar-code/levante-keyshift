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

Reading a record takes one KMS call, moving it to another KMS takes three: unwrap, wrap, and unwrap to verify.
`DecryptBatchAsync` and `MigrateBatchAsync` send the same steps for up to 128 records in one request each.
[Raw results](../../tests/Tests.Benchmarks/results/2026-12-23-batch-sdk.txt).

- A caller has a group of records and waits for all of them before the next group. A batch is one request per step for the group.
  Single operations are a separate call for each record, up to 64 at once for all callers.
- TLS, HTTP/2, records of 4 KiB, all with the same KMS and key. The source is OpenBao 2.7.4, the target is Vault 2.2.2. Reading uses
  Vault.
- The delay is added to the network of the servers and does not limit throughput. The header shows the measured round trip.
- The median of six passes: three on .NET 10 and three on .NET 11. Load average 6–21. Without added delay single passes of a few
  rows differ by 4–6 times, so treat a gain below ×1.5 as no difference.

**Reading, records per second**

| Records in a group | Callers | 0.2 ms, single | 0.2 ms, batch | 5 ms, single | 5 ms, batch | 12 ms, single | 12 ms, batch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 2,500 | 2,400 (×1.0) | 190 | 190 (×1.0) | 83 | 83 (×1.0) |
| 1 | 8 | 7,800 | 7,900 (×1.0) | 1,400 | 1,400 (×1.0) | 660 | 640 (×1.0) |
| 8 | 1 | 7,300 | 19,000 (×2.6) | 1,400 | 1,500 (×1.0) | 650 | 670 (×1.0) |
| 8 | 8 | 12,000 | 52,000 (×4.4) | 8,100 | 11,000 (×1.3) | 4,400 | 5,200 (×1.2) |
| 32 | 1 | 10,000 | 50,000 (×4.8) | 3,900 | 5,900 (×1.5) | 2,300 | 2,600 (×1.1) |
| 32 | 8 | 13,000 | 120,000 (×9.9) | 9,500 | 39,000 (×4.2) | 4,800 | 20,000 (×4.1) |
| 128 | 1 | 12,000 | 74,000 (×6.0) | 7,600 | 20,000 (×2.6) | 4,100 | 9,600 (×2.4) |
| 128 | 8 | 13,000 | 190,000 (×15) | 9,600 | 120,000 (×12) | 4,900 | 67,000 (×14) |

**Moving to another KMS, records per second**

| Records in a group | Callers | 0.2 ms, single | 0.2 ms, batch | 5 ms, single | 5 ms, batch | 12 ms, single | 12 ms, batch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 900 | 870 (×1.0) | 63 | 63 (×1.0) | 28 | 27 (×1.0) |
| 1 | 8 | 3,100 | 2,700 (×0.9) | 480 | 520 (×1.1) | 220 | 220 (×1.0) |
| 8 | 1 | 2,300 | 5,600 (×2.4) | 450 | 500 (×1.1) | 220 | 220 (×1.0) |
| 8 | 8 | 5,400 | 21,000 (×3.9) | 3,100 | 3,800 (×1.2) | 1,500 | 1,700 (×1.1) |
| 32 | 1 | 4,400 | 19,000 (×4.3) | 1,500 | 1,900 (×1.3) | 760 | 860 (×1.1) |
| 32 | 8 | 5,900 | 47,000 (×8.0) | 3,600 | 14,000 (×3.9) | 1,700 | 6,500 (×3.9) |
| 128 | 1 | 4,800 | 30,000 (×6.3) | 2,800 | 6,800 (×2.4) | 1,500 | 3,200 (×2.1) |
| 128 | 8 | 5,600 | 84,000 (×15) | 3,600 | 47,000 (×13) | 1,700 | 24,000 (×15) |

Requests and memory of the client do not depend on the delay:

| Records in a group | Requests per record: reading | Requests per record: moving | KiB per record: reading | KiB per record: moving |
|---:|---:|---:|---:|---:|
| Single calls | 1 | 3 | 13 | 34 |
| 1 | 1 | 3 | 16 | 39 |
| 8 | 0.125 | 0.375 | 7.2 | 16 |
| 32 | 0.031 | 0.094 | 6.2 | 14 |
| 128 | 0.008 | 0.023 | 7.0 | 15 |

What limits the single calls, 8 callers with 128 records each, records per second:

| Calls | Reading, 0.2 ms | Reading, 5 ms | Reading, 12 ms | Moving, 0.2 ms | Moving, 5 ms | Moving, 12 ms |
|---|---:|---:|---:|---:|---:|---:|
| Single, up to 64 at once (the default) | 13,000 | 9,600 | 4,900 | 5,600 | 3,600 | 1,700 |
| Single, `MaxConcurrency = 256` | 13,000 | 13,000 | 12,000 | 6,100 | 5,800 | 5,400 |
| Batches | 190,000 | 120,000 | 67,000 | 84,000 | 47,000 | 24,000 |

- With a short round trip, the limit is the single HTTP/2 connection: raising `MaxConcurrency` gives nothing. In the
  [test of the prototype](../../tests/Tests.Benchmarks/results/2026-12-23-batch.txt) separate connections gave about twice as much for reading.
- With a long round trip, the limit is `MaxConcurrency`: 64 calls per round trip. At 12 ms, raising it to 256 gives 2–3 times more
  without batches.

**Reading.** For one record there is no gain. With the same 64 records in progress (8 callers with 8 records) a batch is 4.4 times
faster at 0.2 ms, and about the same at 5 and 12 ms. For 8 callers the gain is 4–10 times with 32 records and 12–15 times with 128;
for one caller at 12 ms it is 1.1 and 2.4 times. Then a batch also has more records in progress than 64 single calls can have.
Memory per record is about half from 8 records on.

**Moving to another KMS.** The picture is the same: no gain for one record; for 8 callers with 8 records 3.9, 1.2 and 1.1 times; 4–8
times with 32 records, 13–15 times with 128. One caller at 12 ms gains 1.1 and 2.1 times. For scale: at 12 ms a million records take
about 10 minutes with single calls, 3 minutes with `MaxConcurrency = 256` and 40 seconds in batches of 128 from 8 callers, if the KMS
is the only limit.

Not measured: a server with storage and an audit log, other clients on the same server, records of different keys in one batch, and
batches where some records fail.

**Writing.** `EncryptBatchAsync` was measured separately on 27.12.2026 with the same method: records of 4 KiB, Vault 2.2.3, the median
of six passes, load average 4–13. Compare the columns with each other, not with the tables above: the servers and the delays differ
slightly. [Raw results](../../tests/Tests.Benchmarks/results/2026-12-27-batch-write.txt).

| Records in a group | Callers | 0.2 ms, single | 0.2 ms, batch | 5 ms, single | 5 ms, batch | 12 ms, single | 12 ms, batch |
|---:|---:|---:|---:|---:|---:|---:|---:|
| 1 | 1 | 3,900 | 4,100 (×1.0) | 130 | 130 (×1.0) | 67 | 66 (×1.0) |
| 1 | 8 | 10,000 | 10,000 (×1.0) | 970 | 950 (×1.0) | 510 | 510 (×1.0) |
| 8 | 1 | 9,100 | 30,000 (×3.3) | 900 | 990 (×1.1) | 500 | 520 (×1.0) |
| 8 | 8 | 14,000 | 63,000 (×4.4) | 6,000 | 7,000 (×1.2) | 3,600 | 3,900 (×1.1) |
| 32 | 1 | 13,000 | 64,000 (×5.1) | 2,700 | 3,600 (×1.3) | 1,600 | 2,000 (×1.2) |
| 32 | 8 | 14,000 | 140,000 (×9.8) | 7,400 | 25,000 (×3.4) | 4,000 | 15,000 (×3.7) |
| 128 | 1 | 15,000 | 40,000 (×2.8) | 5,800 | 12,000 (×2.0) | 3,300 | 7,400 (×2.3) |
| 128 | 8 | 14,000 | 210,000 (×15) | 7,400 | 83,000 (×11) | 4,000 | 49,000 (×12) |

One record gains nothing. For 8 callers the gain is 3–10 times with 32 records and 11–15 times with 128. One caller at 5 and 12 ms gains
about 2 times with 128 records and nothing noticeable with fewer. One caller with 128 records and no delay is unstable: 35,000–66,000
records per second. `MaxConcurrency = 256` without batches gives 15,000, 14,000 and 13,000 records per second for 8 callers with 128
records each. Memory per record is about half from 8 records on.

## Strict TLS and the usual one

[Strict TLS](../operations/vault.md#requiring-the-group-for-one-provider) against the TLS of the platform, writes of 256 bytes to Vault
2.2.2. [Raw results](../../tests/Tests.Benchmarks/results/2026-12-23-tls.txt). Each number is the median of six passes, three on
.NET 10 and three on .NET 11; load average on macOS 4–12. HTTP/2 is what the adapter uses by default; HTTP/1.1 is here because strict TLS has
only that. The client ran on Linux in a container next to the server (OpenSSL 3.5.5, where the usual TLS takes the hybrid group too)
and on macOS (where it is TLS 1.2 with `P-256`).

| Client | Connection | Threads | Transport | Writes/s | p50, ms | p99, ms | CPU, µs | Allocated, KiB | Connections |
|---|---|---:|---|---:|---:|---:|---:|---:|---:|
| Linux | pooled | 1 | strict, HTTP/1.1 | 7,600 | 0.12 | 0.38 | 120 | 11 | 1 |
| Linux | pooled | 1 | usual, HTTP/1.1 | 8,000 | 0.10 | 0.34 | 110 | 7 | 1 |
| Linux | pooled | 1 | usual, HTTP/2 | 4,800 | 0.18 | 0.56 | 200 | 9 | 1 |
| Linux | pooled | 64 | strict, HTTP/1.1 | 44,000 | 0.80 | 7.49 | 28 | 11 | 64 |
| Linux | pooled | 64 | usual, HTTP/1.1 | 46,000 | 0.79 | 7.75 | 25 | 6 | 64 |
| Linux | pooled | 64 | usual, HTTP/2 | 15,000 | 3.69 | 9.80 | 31 | 9 | 1 |
| Linux | new | 1 | strict, HTTP/1.1 | 890 | 0.94 | 1.54 | 1,100 | 462 | — |
| Linux | new | 1 | usual, HTTP/1.1 | 930 | 0.86 | 1.12 | 1,100 | 84 | — |
| Linux | new | 1 | usual, HTTP/2 | 800 | 1.00 | 1.36 | 1,300 | 84 | — |
| macOS | pooled | 1 | strict, HTTP/1.1 | 5,100 | 0.17 | 0.56 | 200 | 11 | 1 |
| macOS | pooled | 1 | usual, HTTP/1.1 | 5,300 | 0.17 | 0.57 | 190 | 8 | 1 |
| macOS | pooled | 1 | usual, HTTP/2 | 3,800 | 0.23 | 0.74 | 360 | 10 | 1 |
| macOS | pooled | 64 | strict, HTTP/1.1 | 34,000 | 1.27 | 7.47 | 77 | 11 | 64 |
| macOS | pooled | 64 | usual, HTTP/1.1 | 35,000 | 1.24 | 7.60 | 80 | 7 | 64 |
| macOS | pooled | 64 | usual, HTTP/2 | 15,000 | 3.95 | 10.28 | 120 | 10 | 1 |
| macOS | new | 1 | strict, HTTP/1.1 | 520 | 1.66 | 2.58 | 1,600 | 480 | — |
| macOS | new | 1 | usual, HTTP/1.1 | 410 | 2.08 | 4.08 | 1,900 | 110 | — |
| macOS | new | 1 | usual, HTTP/2 | 360 | 2.42 | 4.04 | 2,700 | 111 | — |

- On an open connection strict TLS is as fast as the usual one over HTTP/1.1 and allocates about 4–5 KiB more per write.
- With many threads it is about 2–3 times faster than HTTP/2, because the calls do not share one connection. The price is up to
  `MaxConcurrency` open connections on the server instead of one.
- A new connection takes about as long, but allocates 4–6 times more: about 460–480 KiB. It is made rarely: connections live for five minutes.
  This includes the creation of the provider.

### Limits in CI

The `Strict TLS` workflow runs the same load on Linux x64, three passes for each transport and framework, and fails when a limit is
exceeded. Machines differ in speed, so time and CPU are divided by the result of the usual TLS on the same machine. The spread was
measured on 24 December 2026 on 12 GitHub runners with four CPU models: 24 values for each kind of load.

| Median of three passes | Against | Worst of 24 values | Limit |
|---|---|---:|---:|
| p50 | usual, HTTP/1.1 | 1.12 | 1.25 |
| p99 | usual, HTTP/1.1 | 1.49 | 2.1 |
| CPU per write | usual, HTTP/1.1 | 1.43 | 2.0 |
| p50 | usual, HTTP/2 | 1.00 | 1.25 |
| p99 | usual, HTTP/2 | 2.92 | 4.0 |
| CPU per write | usual, HTTP/2 | 2.05 | 2.75 |
| Allocated per write, pooled connection | — | 10.4 KiB | 11.5 KiB |
| Allocated per write, new connection | — | 440 KiB | 485 KiB |
| Open connections, 1, 16 and 64 threads | — | 1, 20, 64 | 2, 24, 64 |

The limits are in `tests/Tests.Benchmarks/tls_limits.py`. They catch a large regression, not a change of a few percent. The worst ratios
to HTTP/2 are with 64 threads: on these machines with four cores strict TLS has a better p50, but spends up to twice the CPU
and has a longer tail.

Not measured: Windows, a server over a network.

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

Strict TLS and the usual one, with the same `port` and `run`. .NET reads the HTTP/2 switch once per process:

```bash
arguments="https://127.0.0.1:$(port vault) $run/vault/app.token $run/ca.crt"
export DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_HTTP2SUPPORT=1   # 0 for the usual TLS over HTTP/1.1
tests/Tests.Benchmarks/passes.sh 3 tls RequireX25519MLKEM768 $arguments
tests/Tests.Benchmarks/passes.sh 3 tls SystemDefault $arguments
```

The same comparison as in CI, together with the start and the stop of the stand, and the check of the limits:

```bash
tests/Tests.Benchmarks/tls-load.sh 3 > tls-load.txt
python3 tests/Tests.Benchmarks/tls_limits.py tls-load.txt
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

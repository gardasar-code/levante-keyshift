[Русский](README.ru.md) | **English**

# Fuzzing

Searches for inputs that break the parsing of untrusted data. AFL++ generates the inputs, SharpFuzz reports code
coverage to it.

| Target | Code | What counts as a finding |
|---|---|---|
| `envelope` | `EnvelopeReader` | Any exception except `EnvelopeFormatException`; a field that differs from what the reference protobuf codec reads |
| `transit` | `TransitJson`: `ciphertext` and `plaintext` | Any exception except `KeyProviderException`; a value that differs from what `JsonDocument` reads; key bytes left in the buffer after a rejection |

```bash
tests/Tests.Fuzzing/fuzz.sh transit 600   # target and seconds; Docker is required
```

The exit code is 1 if there are findings. To see the exception for a saved input:

```bash
dotnet run --project tests/Tests.Fuzzing -c Release -- transit --replay artifacts/fuzzing/transit/out/default/crashes
```

A finding is fixed together with a test that contains its input. The same targets run in the fast tests on 50,000
repeatable mutations each, so they are checked on every platform without AFL++.

The `transit` target compares values only for strict JSON. `TransitJson` stops at the value it needs and does not check
the rest of the body.

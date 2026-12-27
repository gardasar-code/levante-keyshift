[Русский](README.ru.md) | **English**

# An export for a partner

Decrypts records and encrypts them for a partner who has no access to your KMS, with the original [age](https://age-encryption.org) and a
hybrid key. The plaintext is not written to the disk. When to use it, and what the partner does:
[Giving data to a partner](../../docs/operations/exchange.md).

## Run

You need the .NET 11 SDK with the .NET 10 runtime. The script downloads `age` 1.4.0 for Linux x64, Windows x64 (Git Bash) or macOS arm64
and checks its SHA-256. From the root of the repository:

```bash
work=$(mktemp -d)
tools=$(build/age.sh "$work")
"$tools/age-keygen" -pq -o "$work/key.txt"
"$tools/age-keygen" -y "$work/key.txt" > "$work/partner.txt"
hash() { if command -v sha256sum > /dev/null; then sha256sum; else shasum -a 256; fi | cut -d' ' -f1; }
age=$(ls "$tools"/age "$tools"/age.exe 2> /dev/null | head -1)
dotnet run --project samples/Samples.PartnerExport -- \
  "$age" "$(hash < "$age")" "$work/partner.txt" "$(tr -d '\r\n' < "$work/partner.txt" | hash)" "$work/export.age"
"$tools/age" -d -i "$work/key.txt" "$work/export.age" | tar -tf -
```

The demo makes three records with an in-memory KMS. In your application replace `ReadRecordsAsync` in `Program.cs` with a query that reads
the storage row by row, and keep both hashes in the configuration: here they are calculated from the files only to show the format.

## How it works

| File | What it does |
|---|---|
| `AgeProgram.cs` | Compares `age` with the pinned hash and starts it. The arguments contain only the public key |
| `PartnerRecipient.cs` | Accepts one key `age1pq1` with the confirmed fingerprint and nothing else |
| `PartnerExporter.cs` | Decrypts one record, passes it to `age`, clears it, takes the next. The last file of the archive is the manifest |

After any failure (a corrupted record, an error of the storage, cancellation, a stopped `age`) the process is killed before its input is
closed, the temporary file is deleted, and nothing appears under the final name. If the application itself is killed, a file
`*.part` may stay. It is encrypted and incomplete: delete it.

Not cleared from memory: the buffers of the tar writer and of the pipe, and the memory of `age`.

## Tests

`tests/Tests.Samples/PartnerExportTests.cs` runs the original `age`. Without it the tests are skipped, on GitHub they fail:

```bash
KEYSHIFT_AGE=$(build/age.sh "$(mktemp -d)") dotnet test --project tests/Tests.Samples
```

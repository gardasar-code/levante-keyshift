#!/usr/bin/env bash
# Checks which TLS group the adapter negotiates, on both target frameworks in images with OpenSSL 3.5. Needs Docker.
# A skipped test is a failure here. Usage: tests/Tests.Unit.Vault/tls-groups.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir -p artifacts
dotnet build tests/Tests.Unit.Vault -c Release --nologo -v quiet

run() {
  local log="$PWD/artifacts/tls-groups-$1.log"
  docker run --rm -v "$PWD/tests/Tests.Unit.Vault/bin/Release/$1:/tests:ro" "$2" sh -c \
    'openssl version && dotnet /tests/Levante.Keyshift.Tests.Unit.Vault.dll -class "*.TlsGroupTests" -failSkips -noColor' | tee "$log"
  # The runner succeeds when the filter matches nothing.
  grep -q "Total: [1-9]" "$log"
}

run net10.0 mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:71f8a18b46c3ef17d1b9b5eb1dcaa99a81c67e3f3c9a450e617d7e2781127a27
run net11.0 mcr.microsoft.com/dotnet/aspnet:11.0@sha256:7307feb1b08419ff3d001b9f0280fbc090f5ec31f8de3caddac5b460e9e284a9

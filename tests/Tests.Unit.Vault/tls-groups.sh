#!/usr/bin/env bash
# Checks which TLS group the adapter negotiates with OpenSSL 3.5, and all tests of the strict TLS package on Linux, on both
# target frameworks, except those with public sites. Needs Docker. A skipped test is a failure here. Usage: tests/Tests.Unit.Vault/tls-groups.sh
set -euo pipefail
cd "$(dirname "$0")/../.."

mkdir -p artifacts
dotnet build tests/Tests.Unit.Vault -c Release --nologo -v quiet
dotnet build tests/Tests.Unit.StrictTls -c Release --nologo -v quiet

run() {
  local framework="$1" image="$2" project="$3"
  shift 3
  local log="$PWD/artifacts/tls-groups-$project-$framework.log"
  # .NET 10 does not resolve names in .localhost by itself.
  docker run --rm --add-host xn--bcher-kva.localhost:127.0.0.1 -v "$PWD/tests/$project/bin/Release/$framework:/tests:ro" "$image" sh -c \
    'openssl version && dotnet "/tests/Levante.Keyshift.$0.dll" "$@" -failSkips -noColor' "$project" "$@" | tee "$log"
  # The runner succeeds when the filter matches nothing.
  grep -q "Total: [1-9]" "$log"
}

net10=mcr.microsoft.com/dotnet/aspnet:10.0-resolute@sha256:71f8a18b46c3ef17d1b9b5eb1dcaa99a81c67e3f3c9a450e617d7e2781127a27
net11=mcr.microsoft.com/dotnet/aspnet:11.0@sha256:7307feb1b08419ff3d001b9f0280fbc090f5ec31f8de3caddac5b460e9e284a9

run net10.0 "$net10" Tests.Unit.Vault -class "*.TlsGroupTests"
run net11.0 "$net11" Tests.Unit.Vault -class "*.TlsGroupTests"

# This check is required, so it must not depend on sites of other people. They are only needed on macOS: strict-tls.yml.
run net10.0 "$net10" Tests.Unit.StrictTls -class- "*.PublicSiteTests"
run net11.0 "$net11" Tests.Unit.StrictTls -class- "*.PublicSiteTests"

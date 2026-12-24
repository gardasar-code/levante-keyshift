#!/usr/bin/env bash
# Compares strict TLS with the usual one on the Transit of the stand: starts the stand, runs the three transports one after
# another on both frameworks and stops the stand. Prints the raw results. Needs Docker.
# Usage: tests/Tests.Benchmarks/tls-load.sh <passes>
# Build before that: dotnet build Levante.Keyshift.slnx -c Release
set -euo pipefail
cd "$(dirname "$0")/../.."

passes="${1:?specify the number of passes}"
run=samples/Samples.AppHost/.run
switch=DOTNET_SYSTEM_NET_HTTP_SOCKETSHTTPHANDLER_HTTP2SUPPORT
log=$(mktemp)

# Files of an earlier stand would look like a ready one.
rm -f "$run/vault/app.token"
# Its own process group: otherwise a background process ignores SIGINT and the containers stay.
set -m
dotnet run --project samples/Samples.AppHost > "$log" 2>&1 &
stand=$!
set +m
trap 'kill -INT -- "-$stand" 2> /dev/null || true; wait "$stand" || true' EXIT

port=
for ((i = 0; i < 180; i++)); do
  port=$(docker ps --format '{{.Names}} {{.Ports}}' | sed -nE 's/^vault-[a-z]+ .*127.0.0.1:([0-9]+)->8300.*/\1/p' | head -n 1)
  [[ -n "$port" && -s "$run/vault/app.token" ]] && break
  kill -0 "$stand" 2> /dev/null || break
  sleep 1
done
if [[ -z "$port" || ! -s "$run/vault/app.token" ]]; then
  cat "$log" >&2
  echo "The stand did not start." >&2
  exit 1
fi

server=("https://127.0.0.1:$port" "$run/vault/app.token" "$run/ca.crt")
for ((pass = 1; pass <= passes; pass++)); do
  # The order changes, so a slow period of the machine does not always hit the same transport.
  for ((i = 0; i < 3; i++)); do
    case $(((pass + i) % 3)) in
      0) env "$switch=0" tests/Tests.Benchmarks/passes.sh 1 tls RequireX25519MLKEM768 "${server[@]}" ;;
      1) env "$switch=0" tests/Tests.Benchmarks/passes.sh 1 tls SystemDefault "${server[@]}" ;;
      2) env "$switch=1" tests/Tests.Benchmarks/passes.sh 1 tls SystemDefault "${server[@]}" ;;
    esac
  done
done

#!/usr/bin/env bash
# Runs the benchmarks on both frameworks several times, in alternating order, and prints the raw results with their conditions.
# Usage: tests/Tests.Benchmarks/passes.sh <passes> <arguments of Tests.Benchmarks.dll>
# MAX_LOAD=15 waits before every pass until the load average of the last minute is below 15.
# Build before that: dotnet build Levante.Keyshift.slnx -c Release
set -euo pipefail

passes="${1:?specify the number of passes}"
shift
bin="$(cd "$(dirname "$0")" && pwd)/bin/Release"

# The tree of src/ identifies the measured code even after a rebase.
echo "commit $(git -C "$bin" rev-parse --short HEAD), src tree $(git -C "$bin" rev-parse --short HEAD:src), $(date -u +%Y-%m-%d)"
for ((pass = 1; pass <= passes; pass++)); do
  ((pass % 2)) && order="net10.0 net11.0" || order="net11.0 net10.0"
  for framework in $order; do
    while (($(uptime | sed -E 's/.*averages?: *([0-9]+).*/\1/') >= ${MAX_LOAD:-1000000})); do sleep 5; done
    echo
    echo "## Pass $pass, $framework"
    echo "before:$(uptime | sed 's/.*load/ load/')"
    dotnet "$bin/$framework/Tests.Benchmarks.dll" "$@"
    echo "after:$(uptime | sed 's/.*load/ load/')"
  done
done

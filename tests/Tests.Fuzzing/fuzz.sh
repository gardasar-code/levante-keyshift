#!/usr/bin/env bash
# Fuzzes a target with AFL++ in a container. Usage: tests/Tests.Fuzzing/fuzz.sh envelope|transit [seconds]
# The corpus and findings stay in artifacts/fuzzing/<target> and are reused by the next run.
set -euo pipefail

target="${1:?specify a target: envelope or transit}"
seconds="${2:-60}"
case "$target" in envelope | transit) ;; *) echo "unknown target: $target" >&2; exit 2 ;; esac

cd "$(dirname "$0")/../.."
work="$PWD/artifacts/fuzzing/$target"
app=Levante.Keyshift.Tests.Fuzzing.dll
mkdir -p "$work"

# A fresh build every time: an instrumented assembly cannot be instrumented again.
rm -rf "$work/bin"
dotnet publish tests/Tests.Fuzzing -c Release -o "$work/bin" --nologo -v quiet
dotnet "$work/bin/$app" "$target" --seed "$work/seeds"
dotnet tool restore > /dev/null
dotnet sharpfuzz "$work/bin/Levante.Keyshift.dll"
dotnet sharpfuzz "$work/bin/Levante.Keyshift.Vault.dll"

docker build -q -t keyshift-fuzzing - < tests/Tests.Fuzzing/Dockerfile > /dev/null
# AFL++ makes its directories private: on Linux they must belong to the user who reads the findings below.
docker run --rm --user "$(id -u):$(id -g)" --shm-size=256m -v "$work:/work" \
  -e AFL_SKIP_BIN_CHECK=1 -e AFL_NO_UI=1 -e AFL_SKIP_CPUFREQ=1 -e AFL_NO_AFFINITY=1 -e AFL_AUTORESUME=1 \
  -e AFL_I_DONT_CARE_ABOUT_MISSING_CRASHES=1 \
  keyshift-fuzzing afl-fuzz -V "$seconds" -t 5000 -m none -i /work/seeds -o /work/out \
  dotnet "/work/bin/$app" "$target" > "$work/afl.log" || { tail -20 "$work/afl.log" >&2; exit 1; }

grep -E "execs_done|execs_per_sec|saved_crashes|saved_hangs" "$work/out/default/fuzzer_stats"
[ -z "$(find "$work/out/default/crashes" "$work/out/default/hangs" -name 'id*' -print -quit)" ] || {
  echo "findings: $work/out/default/{crashes,hangs}" >&2
  exit 1
}

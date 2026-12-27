#!/usr/bin/env bash
# Downloads the original age of the pinned version for the tests of samples/Samples.PartnerExport and checks its hash.
# Prints the folder with age and age-keygen: pass it to the tests in KEYSHIFT_AGE.
# Usage: build/age.sh <empty folder>
set -euo pipefail

version=v1.4.0
case "$(uname -s)-$(uname -m)" in
  Linux-x86_64) file=linux-amd64.tar.gz hash=63d2f666efd5456eff86c956449ecb322f2b6eb6c5a5af4714ebb318650867cd ;;
  Darwin-arm64) file=darwin-arm64.tar.gz hash=4df1e454ac5385da12332df159e74c1c834cd59aac80dc084d0dcac3a9ce4876 ;;
  MINGW*-x86_64 | MSYS*-x86_64) file=windows-amd64.zip hash=127128b0b996b289f83515cf623665c720260cbfbb3546fbf5954e5f50b7b45f ;;
  *) echo "age is not pinned for $(uname -sm)" >&2; exit 1 ;;
esac

mkdir -p "$1"
archive="$1/age-$version-$file"
curl -sSfL --retry 3 -o "$archive" "https://github.com/FiloSottile/age/releases/download/$version/age-$version-$file"
if command -v sha256sum > /dev/null; then actual=$(sha256sum < "$archive"); else actual=$(shasum -a 256 < "$archive"); fi
if [[ "${actual%% *}" != "$hash" ]]; then
  echo "The hash of $archive is not the pinned one" >&2
  exit 1
fi

case "$file" in
  # Git Bash on GitHub has no unzip, and its own tar does not read zip. The tar of Windows does.
  *.zip) "$SYSTEMROOT/System32/tar.exe" -xf "$archive" -C "$1" ;;
  *) tar -xzf "$archive" -C "$1" ;;
esac
echo "$1/age"

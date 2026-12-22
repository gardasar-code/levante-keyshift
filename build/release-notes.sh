#!/usr/bin/env bash
# Prints the section of the given version from the English CHANGELOG.md without its heading: the GitHub Release text.
# Usage: build/release-notes.sh <version without v>
set -euo pipefail

version="${1:?specify a version, for example 0.1.0-preview.1}"
awk -v heading="## [$version]" '
  index($0, heading) == 1 { found = 1; next }
  found && /^## \[/ { exit }
  found { print }
  END { if (!found) exit 1 }
' CHANGELOG.md

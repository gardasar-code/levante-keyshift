#!/usr/bin/env bash
# Prints "false" when only website files differ between two commits, otherwise "true". The code checks do not read these files.
# Usage: build/code-changed.sh <base> <head>
set -euo pipefail

# Without --no-renames a file moved from src/ to site/ would show only its new place.
files=$(git diff --name-only --no-renames "$1" "$2")
if [[ -n "$files" ]] && ! grep -qvE '^(site/.*|build/site\.sh|build/site_finish\.py|CHANGELOG(\.ru)?\.md)$' <<< "$files"; then
  echo false
else
  echo true
fi

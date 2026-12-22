#!/usr/bin/env bash
# Печатает раздел английского CHANGELOG.md указанной версии без заголовка: текст GitHub Release.
# Использование: build/release-notes.sh <версия без v>
set -euo pipefail

version="${1:?укажите версию, например 0.1.0-preview.1}"
awk -v heading="## [$version]" '
  index($0, heading) == 1 { found = 1; next }
  found && /^## \[/ { exit }
  found { print }
  END { if (!found) exit 1 }
' CHANGELOG.md

#!/usr/bin/env bash
# Гейты выпуска по тегу. Ничего не публикует, только проверяет.
# Использование: build/release-check.sh <тег> [ветка, по умолчанию origin/main]
set -euo pipefail

tag="${1:?укажите тег, например v0.1.0-preview.1}"
branch="${2:-origin/main}"
failed=0
fail() { echo "::error::$1"; failed=1; }

if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
  fail "Тег $tag не соответствует vX.Y.Z или vX.Y.Z-prerelease."
  exit 1
fi

version="${tag#v}"

# Тег ставится только на код, прошедший проверки в main.
if ! git merge-base --is-ancestor "$tag^{commit}" "$branch"; then
  fail "Коммит тега $tag не входит в историю $branch."
fi

# Журнал ведётся на двух языках: раздел версии нужен в обоих файлах.
for changelog in CHANGELOG.md CHANGELOG.ru.md; do
  if ! grep -qF "## [$version]" "$changelog"; then
    fail "В $changelog нет раздела ## [$version]."
  fi
done

# Стабильный выпуск не содержит невыпущенного API: его переносят в PublicAPI.Shipped.txt.
if [[ "$version" != *-* ]]; then
  for file in src/*/PublicAPI.Unshipped.txt; do
    if grep -vqE '^(#nullable enable)?[[:space:]]*$' "$file"; then
      fail "$file не пуст: перенесите API в PublicAPI.Shipped.txt."
    fi
  done
fi

if (( failed )); then
  exit 1
fi

echo "Тег $tag готов к выпуску версии $version."

#!/usr/bin/env bash
# Release gates for a tag. Publishes nothing, only checks.
# Usage: build/release-check.sh <tag> [branch, origin/main by default]
set -euo pipefail

tag="${1:?specify a tag, for example v0.1.0-preview.1}"
branch="${2:-origin/main}"
failed=0
fail() { echo "::error::$1"; failed=1; }

if [[ ! "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?$ ]]; then
  fail "Tag $tag does not match vX.Y.Z or vX.Y.Z-prerelease."
  exit 1
fi

version="${tag#v}"

# A tag goes only on code that passed the checks in main.
if ! git merge-base --is-ancestor "$tag^{commit}" "$branch"; then
  fail "The commit of tag $tag is not in the history of $branch."
fi

# The files below are read from the working copy.
if [[ "$(git rev-parse HEAD)" != "$(git rev-parse "$tag^{commit}")" ]] || ! git diff --quiet HEAD; then
  fail "The working copy is not exactly $tag: check it out without local changes."
fi

# The changelog is kept in two languages: both files need the version section.
for changelog in CHANGELOG.md CHANGELOG.ru.md; do
  if ! awk -v heading="## [$version]" '
    /^## \[/ { inside = index($0, heading) == 1; next }
    inside && /^- / { found = 1 }
    END { exit !found }
  ' "$changelog"; then
    fail "$changelog has no section ## [$version] or it is empty."
  fi
done

# A stable release has no unshipped API: it is moved to PublicAPI.Shipped.txt. Its README goes into the packages.
if [[ "$version" != *-* ]]; then
  for readme in README.md README.ru.md; do
    if grep -q -- '--prerelease' "$readme"; then
      fail "$readme still installs a pre-release."
    fi
  done
  for file in src/*/PublicAPI.Unshipped.txt; do
    if grep -vqE '^(#nullable enable)?[[:space:]]*$' "$file"; then
      fail "$file is not empty: move the API to PublicAPI.Shipped.txt."
    fi
  done
fi

if (( failed )); then
  exit 1
fi

echo "Tag $tag is ready to release version $version."

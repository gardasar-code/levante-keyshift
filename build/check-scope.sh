#!/usr/bin/env bash
# Decides by the changed files which checks a pull request needs. Prints two lines for GITHUB_OUTPUT:
#   code=false       only the website, the changelog or the issue and PR templates differ: no code checks
#   platforms=false  the fast tests on Windows and macOS are not needed, Ubuntu is enough
# A file that is not listed here needs every check.
# Usage: build/check-scope.sh <base> <head>
set -euo pipefail

no_code='site/.*|build/site\.sh|build/site_finish\.py|CHANGELOG(\.ru)?\.md|\.github/ISSUE_TEMPLATE/.*|\.github/pull_request_template\.md'
# The fast tests do not read these files. ci.yml is not here: it defines the checks on all systems.
# The samples are named one by one: Tests.Samples runs Samples.CustomAdapter, Samples.LargeObjects and
# Samples.PartnerExport on all systems.
no_platforms="$no_code"'|build/rerun-macos\.sh|docs/.*|samples/Kubernetes/.*|samples/Samples\.(AppHost|ConsoleDemo|EntityFrameworkCore|PackageDemo|PackageTrial|SearchDemo|WebDemo)/.*|samples/Samples\.(CustomAdapter|LargeObjects|PartnerExport)/[^/]*\.md|[^/]*\.md|contracts/[^/]*\.md|\.github/dependabot\.yml|\.github/workflows/(codeql|fuzzing|release|rerun-macos|scorecard|site|strict-tls)\.yml'

# Without --no-renames a file moved from src/ to site/ would show only its new place.
files=$(git diff --name-only --no-renames "$1" "$2")

# "false" when every changed file matches the pattern. An empty difference is not a reason to skip.
needed() {
  if [[ -n "$files" ]] && ! grep -qvE "^($1)$" <<< "$files"; then echo false; else echo true; fi
}

echo "code=$(needed "$no_code")"
echo "platforms=$(needed "$no_platforms")"

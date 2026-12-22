#!/usr/bin/env bash
# Builds the project site into site/_site: the landing pages, docs/ and the API reference. Publishes nothing.
# Usage: build/site.sh
set -euo pipefail
cd "$(dirname "$0")/.."

dotnet tool restore
dotnet docfx site/docfx.json
python3 build/site_finish.py site/_site

#!/usr/bin/env bash
# CycloneDX SBOM for every built package. Run after dotnet pack: the version is taken from the .nupkg name.
# Usage: build/sbom.sh <package directory> [project, all by default]
set -euo pipefail

packages="${1:?specify the package directory}"
mkdir -p "$packages/sbom"
dotnet tool restore >/dev/null

for project in src/${2:-*}/*.csproj; do
  # Keyshift.Vault.StrictTls has no package without PackStrictTls=true.
  [[ "$(dotnet msbuild "$project" -getProperty:IsPackable)" == true ]] || continue
  id="$(dotnet msbuild "$project" -getProperty:PackageId)"
  package="$(find "$packages" -maxdepth 1 -name "$id.[0-9]*.nupkg" | head -n 1)"
  if [[ -z "$package" ]]; then
    echo "No package $id in $packages" >&2
    exit 1
  fi

  version="$(basename "$package" .nupkg)"
  version="${version#"$id."}"
  # SourceLink is used only at build time and is not part of the package.
  dotnet dotnet-CycloneDX "$project" \
    --exclude-dev --include-project-references --set-nuget-purl \
    --exclude-filter "Microsoft.SourceLink.GitHub,Microsoft.SourceLink.Common,Microsoft.Build.Tasks.Git" \
    --set-type Library --set-name "$id" --set-version "$version" \
    --output-format Json --output "$packages/sbom" --filename "$id.$version.cdx.json" >/dev/null

  # CycloneDX does not see the MinVer version of references to sibling projects. All packages share one version.
  python3 - "$packages/sbom/$id.$version.cdx.json" "$version" <<'PY'
import json, sys
path, version = sys.argv[1], sys.argv[2]
with open(path, encoding="utf-8") as file:
    bom = json.load(file)
renamed = {}
for component in bom.get("components", []):
    if component["name"].startswith("Levante.Keyshift"):
        purl = f"pkg:nuget/{component['name']}@{version}"
        for key in ("purl", "bom-ref"):
            if key in component:
                renamed[component[key]] = purl
                component[key] = purl
        component["version"] = version
text = json.dumps(bom, ensure_ascii=False, indent=2)
for before, after in renamed.items():
    text = text.replace(f'"{before}"', f'"{after}"')
with open(path, "w", encoding="utf-8") as file:
    file.write(text)
PY
  echo "$packages/sbom/$id.$version.cdx.json"
done

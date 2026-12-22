#!/usr/bin/env bash
# SBOM CycloneDX для каждого собранного пакета. Запуск после dotnet pack: версию берёт из имени .nupkg.
# Использование: build/sbom.sh <каталог с пакетами>
set -euo pipefail

packages="${1:?укажите каталог с пакетами}"
mkdir -p "$packages/sbom"
dotnet tool restore >/dev/null

for project in src/*/*.csproj; do
  id="$(dotnet msbuild "$project" -getProperty:PackageId)"
  package="$(find "$packages" -maxdepth 1 -name "$id.[0-9]*.nupkg" | head -n 1)"
  if [[ -z "$package" ]]; then
    echo "Нет пакета $id в $packages" >&2
    exit 1
  fi

  version="$(basename "$package" .nupkg)"
  version="${version#"$id."}"
  # SourceLink подключается только при сборке и в пакет не входит.
  dotnet dotnet-CycloneDX "$project" \
    --exclude-dev --include-project-references --set-nuget-purl \
    --exclude-filter "Microsoft.SourceLink.GitHub,Microsoft.SourceLink.Common,Microsoft.Build.Tasks.Git" \
    --set-type Library --set-name "$id" --set-version "$version" \
    --output-format Json --output "$packages/sbom" --filename "$id.$version.cdx.json" >/dev/null

  # CycloneDX не видит версию от MinVer у ссылок на соседние проекты. Все пакеты выпускаются одной версией.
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

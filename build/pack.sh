#!/usr/bin/env bash
# pack.sh [version] — the NuGet packages of src/: dist/nupkg/<PackageId>.<version>.nupkg.  Nothing is published.
# The packages name the platform's libraries at FwVersion (Directory.Build.targets, or the environment).
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OUT="$ROOT/dist/nupkg"
rm -rf "$OUT"; mkdir -p "$OUT"
# the lowest FSharp.Core the libraries work with, not the one of the SDK that packs them
VERSION="${1:-0.1.0-preview}"
# a version given is a release of the platform or a local feed (fsharp-wasm-core tools/fw/feed.sh): the libraries below are named at it, unless FwVersion says another
FW=()
[[ -n "${FwVersion:-}" || $# -eq 0 ]] || FW=("-p:FwVersion=$VERSION")
for project in $(grep -l '<IsPackable>true' "$ROOT"/src/*/*.fsproj | sort); do
  dotnet pack "$project" -c Release -p:Version="$VERSION" "${FW[@]}" -p:FSharpCoreImplicitPackageVersion=10.0.100 -o "$OUT" --nologo -v q
done
ls -1 "$OUT"

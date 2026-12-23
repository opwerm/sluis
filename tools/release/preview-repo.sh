#!/usr/bin/env bash
# The apt and dnf trees of the preview repository, from the newest preview builds (docs/distribution/packages.md, "Preview packages").
#
#   tools/release/preview-repo.sh <builds-dir> <out-dir> [<keep>]     keep: 20 builds
#
# <builds-dir> holds one directory for each build, named by its version, with its .deb and .rpm files and its SHA256SUMS: what
# preview.yaml uploads as preview-packages-<version>. The version orders the builds, not the date of a file. An older build is left out
# of the trees and named, and nothing is deleted. The trees are not signed: tools/release/preview-sign.sh does that.
#
# SLUIS_PACKAGES_TOOL is the executable of tools/release/packages, for a runner without Go; when it is not set, go runs it.
set -euo pipefail
builds=${1:?usage: preview-repo.sh <builds-dir> <out-dir> [<keep>]}
out=${2:?usage: preview-repo.sh <builds-dir> <out-dir> [<keep>]}
keep=${3:-20}
[[ "$keep" =~ ^[1-9][0-9]*$ ]] || { echo "preview-repo: '$keep' is not a number of builds" >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
builds=$(cd "$builds" && pwd)
mkdir -p "$out"
out=$(cd "$out" && pwd)

# A tilde in place of the dash, as in the packages, so that a pre-release sorts below its release; `sort -V` reads it as dpkg does.
mapfile -t versions < <(find "$builds" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sed 's/-/~/' | LC_ALL=C sort -V | sed 's/~/-/')
[ "${#versions[@]}" -gt 0 ] || { echo "preview-repo: no build in $builds" >&2; exit 1; }
old=$((${#versions[@]} > keep ? ${#versions[@]} - keep : 0))
for v in "${versions[@]:0:old}"; do echo "preview-repo: left out, older than the newest $keep: $v"; done
dirs=()
for v in "${versions[@]:old}"; do dirs+=("$builds/$v"); done

if [ -n "${SLUIS_PACKAGES_TOOL:-}" ]; then
    "$SLUIS_PACKAGES_TOOL" repo -preview -out "$out" "${dirs[@]}"
else
    go -C "$root/tools/release/packages" run . repo -preview -out "$out" "${dirs[@]}"
fi

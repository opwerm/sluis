#!/usr/bin/env bash
# Build the executables of deploy/boards/native.list for one architecture inside an Ubuntu 22.04 userland, with docker buildx, into
# dist/native/<arch>/. Run it from the repository root: `just build-native [arm64|amd64]`; the other architecture than the host's runs
# under QEMU. SLUIS_VERSION is the version to stamp, 0.0.0-dev when unset. `just build-arm64` picks the arm64 ones up for the boards
# deploy, and `just release-build` takes both, at the version of the release (tools/release/native-go.sh). CI builds the same on a
# hosted runner of each architecture (native.yaml).
set -euo pipefail

arch=${1:-arm64}
case "$arch" in
arm64) machine="ARM aarch64" ;;
amd64) machine="x86-64" ;;
*) echo "build-native: '$arch' is not arm64 or amd64" >&2; exit 2 ;;
esac
command -v docker >/dev/null || { echo "build-native: docker is not on PATH" >&2; exit 1; }
command -v file >/dev/null || { echo "build-native: file is not on PATH" >&2; exit 1; }
docker buildx version >/dev/null 2>&1 || { echo "build-native: docker buildx is not available" >&2; exit 1; }

out=dist/native/$arch
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# --platform runs the userland of the architecture; on a host of the other one that is QEMU (binfmt).
docker buildx build --platform "linux/$arch" --target artifact --output "type=local,dest=$tmp" \
	--build-arg "SLUIS_VERSION=${SLUIS_VERSION:-0.0.0-dev}" -f deploy/boards/Dockerfile.native .

[ -d "$tmp/$arch" ] || { echo "build-native: the build made no $arch output" >&2; exit 1; }
rm -rf "$out"
mkdir -p "$(dirname "$out")"
mv "$tmp/$arch" "$out"

# Each one is a dynamically linked ELF of the architecture (it links libpcsclite and glibc).
bad=0
while IFS=$'\t' read -r pkg _tags; do
	[ -n "$pkg" ] || continue
	[[ "$pkg" != '#'* ]] || continue
	[ -f "$out/$pkg" ] || { echo "build-native: no $pkg in $out" >&2; bad=1; continue; }
	desc=$(file -b "$out/$pkg")
	for want in "ELF 64-bit LSB" "$machine" "dynamically linked"; do
		case "$desc" in *"$want"*) ;; *) echo "build-native: $pkg: not \"$want\": $desc" >&2; bad=1 ;; esac
	done
	printf '%-40s %s\n' "$pkg" "$desc"
done <deploy/boards/native.list
[ "$bad" -eq 0 ] || exit 1
echo "build-native: done, in $out"

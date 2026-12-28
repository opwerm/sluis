#!/usr/bin/env bash
# One part of the Rust executables of a preview build: one target, and every <of>-th Rust build of .goreleaser.yaml from the <part>-th.
#
#   tools/release/preview-rust.sh <target> <part>/<of>   build them into dist/preview-rust/<target>-<part>.tar
#   tools/release/preview-rust.sh list <part>/<of>       print the build id and the executable of each, and build nothing
#
# preview.yaml runs the parts beside each other, because cargo holds one lock for the target directory and so one GoReleaser run builds
# one executable at a time. GoReleaser builds a part too, with the builds of .goreleaser.yaml cut to one target, so the command, the
# features (those of one package, never of several) and the environment are those of a release. The join then runs `just preview-packages`
# with SLUIS_RUST_PREBUILT=1, over the unpacked archives of all parts (tools/release/cargo-auditable.sh).
set -euo pipefail
target=${1:?usage: preview-rust.sh <target>|list <part>/<of>}
if [[ "${2:-}" =~ ^([1-9][0-9]*)/([1-9][0-9]*)$ ]] && ((BASH_REMATCH[1] <= BASH_REMATCH[2])); then
    part=${BASH_REMATCH[1]} of=${BASH_REMATCH[2]}
else
    echo "preview-rust: '${2:-}' is not a part such as 1/2" >&2
    exit 2
fi
builds=$(awk -v part="$part" -v of="$of" '
    /^  - id: / { id = $3; rust = 0 }
    /^    builder: rust$/ { rust = 1 }
    rust && /^    binary: / { if (n++ % of == part - 1) print id, $2 }' .goreleaser.yaml)
[ -n "$builds" ] || { echo "preview-rust: part $part/$of of .goreleaser.yaml has no Rust build" >&2; exit 1; }
if [ "$target" = list ]; then
    echo "$builds"
    exit 0
fi
case "$target" in
    x86_64-unknown-linux-musl) arch=amd64 ;;
    aarch64-unknown-linux-musl) arch=arm64 ;;
    *) echo "preview-rust: '$target' is not a target of the release" >&2; exit 2 ;;
esac

unset GITHUB_TOKEN GH_TOKEN ACTIONS_ID_TOKEN_REQUEST_TOKEN ACTIONS_ID_TOKEN_REQUEST_URL
ids=() files=()
while read -r id binary; do
    ids+=("--id=$id")
    files+=("target/$target/release/$binary")
done <<<"$builds"
config=$(mktemp)
trap 'rm -f "$config"' EXIT
tools/release/preview-config.sh "$arch" >"$config"
version=$(tools/release/preview-version.sh)
tools/release/zig-wrappers.sh
GORELEASER_CURRENT_TAG="v$version" goreleaser build --config "$config" --clean --skip=validate "${ids[@]}"
mkdir -p dist/preview-rust
tar -cf "dist/preview-rust/$target-$part.tar" "${files[@]}"

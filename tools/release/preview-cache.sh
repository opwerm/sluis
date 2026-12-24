#!/usr/bin/env bash
# Make target/ ready to be kept as the cache of a preview build: remove what cargo made of this repository's own packages.
#
#   tools/release/preview-cache.sh <target>
#
# What stays is the compiled third-party crates, which Cargo.lock pins. So the cache is the same for every commit with that lock file, and
# a preview build always compiles the code of sluis itself.
set -euo pipefail
target=${1:?usage: preview-cache.sh <target>}
mapfile -t own < <(cargo metadata --no-deps --offline --format-version 1 | jq -r '.packages[] | "--package=" + .name')
[ ${#own[@]} -gt 0 ] || { echo "preview-cache: the workspace has no package" >&2; exit 1; }
cargo clean --offline --release --target "$target" "${own[@]}"
du -sh "target/$target" target/release 2>/dev/null || true

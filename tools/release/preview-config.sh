#!/usr/bin/env bash
# The GoReleaser configuration of a preview build with one architecture: .goreleaser.yaml with every build cut to it.
#
#   tools/release/preview-config.sh <amd64|arm64>    print it
#
# Everything else is that of a release. It fails when a build was not cut, so a new way to write an architecture in .goreleaser.yaml
# (which is generated) is an error here and not a build of more than was asked for.
set -euo pipefail
case "${1:?usage: preview-config.sh <amd64|arm64>}" in
    amd64) target=x86_64-unknown-linux-musl ;;
    arm64) target=aarch64-unknown-linux-musl ;;
    *) echo "preview-config: '$1' is not an architecture of the release" >&2; exit 2 ;;
esac
config=$(sed -e "s/^    targets: \[.*\]\$/    targets: [$target]/" -e "s/^    goarch: \[.*\]\$/    goarch: [$1]/" .goreleaser.yaml)
builds=$(grep -c '^    builder: ' <<<"$config")
cut=$(grep -cxF -e "    targets: [$target]" -e "    goarch: [$1]" <<<"$config")
[ "$builds" -gt 0 ] && [ "$builds" = "$cut" ] || { echo "preview-config: $cut of $builds builds of .goreleaser.yaml are cut to $1" >&2; exit 1; }
printf '%s\n' "$config"

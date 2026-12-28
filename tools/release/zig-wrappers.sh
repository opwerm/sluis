#!/usr/bin/env bash
# Makes the linker wrappers of cargo-zigbuild before GoReleaser starts several Rust builds beside each other.
#
# Each cargo-zigbuild makes them in its cache folder when they are not there, and it asks "is it there?" and makes the link in two
# steps (symlink_wrapper in src/zig/wrapper.rs, 0.23.4). On an empty cache two builds meet between the two, and the second ends with
# "File exists (os error 17)", which fails the whole release after every other build is done. One run alone first leaves nothing to
# make. CARGO=true is the cargo that it calls at the end: nothing is compiled.
set -euo pipefail
for target in x86_64-unknown-linux-musl aarch64-unknown-linux-musl; do
    CARGO=true cargo-zigbuild zigbuild --release --target="$target"
done

#!/usr/bin/env bash
# `cargo auditable <subcommand> ...` for GoReleaser's Rust builder, which runs `<tool> <command> <flags>` and so cannot
# say `cargo auditable zigbuild`: it runs this file as the tool, with `zigbuild` as the command. cargo-auditable records
# the crates of the build in the executable, where syft reads them for the SBOM (ADR 0013, "Signing and checksums").
#
# With SLUIS_RUST_PREBUILT=1 it builds nothing: the executables are already in target/, built by the parts of a preview build
# (tools/release/preview-rust.sh), and GoReleaser takes them from there. It fails on one that is not there. Only preview.yaml sets it.
set -euo pipefail
[ "${SLUIS_RUST_PREBUILT:-}" != 1 ] || exit 0
exec cargo auditable "$@"

#!/usr/bin/env bash
# `go build` for the executables of a release that link a C library (deploy/boards/native.list: the card driver), for GoReleaser's Go
# builder, which runs `<tool> build <flags> -o <file> <package>`. It compiles nothing: a cross-compile cannot make them, so the job
# `native` (native.yaml; `just build-native` on a workstation) has built each one natively, with cgo, into
# dist/native/<arch>/<package>, and this puts that file where GoReleaser looks for its build. The archive, the checksums, the SBOM and the
# packages are then made from it as from every other executable. It fails when the file is not there, or is of another version.
set -euo pipefail
[ "${1:-}" = build ] || exec go "$@"
out=
for ((i = 1; i < $#; i++)); do
    [ "${!i}" != -o ] || { j=$((i + 1)); out=${!j}; }
done
package=${!#}
package=${package#./}
: "${out:?native-go: no -o in the arguments of the build}"
: "${GOARCH:?native-go: GOARCH is not set}" "${SLUIS_VERSION:?native-go: SLUIS_VERSION is not set}"
built=dist/native/$GOARCH/$package
how="run \`SLUIS_VERSION=$SLUIS_VERSION just build-native $GOARCH\` first"
[ -f "$built" ] || { echo "native-go: there is no $built: $how" >&2; exit 1; }
grep -qF -- "$SLUIS_VERSION" "$built" || { echo "native-go: $built is not of the version $SLUIS_VERSION: $how" >&2; exit 1; }
mkdir -p "$(dirname "$out")"
install -m 0755 "$built" "$out"

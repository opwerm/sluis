#!/usr/bin/env bash
# The version of the preview packages of one commit (docs/distribution/packages.md, "Preview packages").
#
#   tools/release/preview-version.sh [<commit>]     default: HEAD
#
#   no v0 release yet            ->  0.1.0-alpha.0.20261223153317.ga37cccb4c1cc
#   last release v0.1.0-alpha.1  ->  0.1.0-alpha.1.20261223153317.ga37cccb4c1cc
#   last release v0.1.0          ->  0.1.1-alpha.0.20261223153317.ga37cccb4c1cc
#
# It is the last release followed by the commit time (UTC) and the commit, and not a guess of the next release. So it sorts above the
# last release (it is that version and more), below whichever release comes next (alpha.2, 0.1.0, ...), and by commit time among the
# previews of one release: in semantic versioning, and, with the tilde the packages write for the first dash, for dpkg and for rpm
# (tools/release/preview_test.go compares it by the rules of semantic versioning, tools/release/preview-smoke.sh asks dpkg and rpm). A
# stable release has no pre-release to extend, so its previews are the alpha.0 of the next patch, which no release is ever called. The
# commit follows a `g`, so that a hash of digits alone is not a number.
#
# The last release is the highest v0 tag on a commit BEFORE this one (ADR 0087; a v1 tag is of the line of v1, and the 2.x alpha is
# not of these versions). A tag on the commit itself does not count: the commit keeps its version when it is released later and its
# build runs again. While there is no such tag the version is 0.1.0-alpha.0 and more, which sorts below 0.1.0 and its alphas from
# alpha.1 on. It sorts below the earlier previews of 2.0.0 too: a host that has one moves to these by a downgrade.
set -euo pipefail
commit=$(git rev-parse --verify --quiet "${1:-HEAD}^{commit}") || { echo "preview-version: '${1:-HEAD}' is not a commit" >&2; exit 2; }
[ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "preview-version: this clone is shallow, so a release may be missing: fetch the history and the tags" >&2; exit 1; }
[ -n "$(git tag -l 'v0.*' 'v2.0.0-alpha.1')" ] || { echo "preview-version: no release tag (v0.* or v2.0.0-alpha.1) in this clone: fetch the tags" >&2; exit 1; }
tag=$(git tag --merged "$commit" --no-contains "$commit" -l 'v0.*' | grep -E '^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z]+\.(0|[1-9][0-9]*))?$' |
    sed 's/-/~/' | LC_ALL=C sort -V | tail -1 | sed 's/~/-/' || true)
base=${tag#v}
if [ -z "$base" ]; then
    base=0.1.0-alpha.0
elif [[ "$base" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    base="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-alpha.0"
fi
time=$(TZ=UTC git log -1 --no-show-signature --date=format-local:%Y%m%d%H%M%S --format=%cd "$commit")
echo "$base.$time.g${commit:0:12}"

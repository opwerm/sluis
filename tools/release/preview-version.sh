#!/usr/bin/env bash
# The version of the preview packages of one commit (docs/distribution/packages.md, "Preview packages").
#
#   tools/release/preview-version.sh [<commit>]     default: HEAD
#
#   last release v2.0.0-alpha.1  ->  2.0.0-alpha.1.20261223153317.ga37cccb4c1cc
#   last release v2.0.0          ->  2.0.1-alpha.0.20261223153317.ga37cccb4c1cc
#
# It is the last release followed by the commit time (UTC) and the commit, and not a guess of the next release. So it sorts above the
# last release (it is that version and more), below whichever release comes next (alpha.2, 2.0.0, ...), and by commit time among the
# previews of one release: in semantic versioning, and, with the tilde the packages write for the first dash, for dpkg and for rpm
# (tools/release/preview_test.go compares it by the rules of semantic versioning, tools/release/preview-smoke.sh asks dpkg and rpm). A
# stable release has no pre-release to extend, so its previews are the alpha.0 of the next patch, which no release is ever called. The
# commit follows a `g`, so that a hash of digits alone is not a number.
#
# The last release is the highest v2 tag on a commit BEFORE this one. A tag on the commit itself does not count: the commit keeps
# its version when it is released later and its build runs again.
set -euo pipefail
commit=$(git rev-parse --verify --quiet "${1:-HEAD}^{commit}") || { echo "preview-version: '${1:-HEAD}' is not a commit" >&2; exit 2; }
[ "$(git rev-parse --is-shallow-repository)" = false ] || { echo "preview-version: this clone is shallow, so a release may be missing: fetch the history and the tags" >&2; exit 1; }
tag=$(git tag --merged "$commit" --no-contains "$commit" -l 'v2.*' | grep -E '^v2\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z]+\.(0|[1-9][0-9]*))?$' |
    sed 's/-/~/' | LC_ALL=C sort -V | tail -1 | sed 's/~/-/' || true)
[ -n "$tag" ] || { echo "preview-version: no v2.* release tag before $commit in this clone: fetch the tags" >&2; exit 1; }
base=${tag#v}
if [[ "$base" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
    base="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-alpha.0"
fi
time=$(TZ=UTC git log -1 --no-show-signature --date=format-local:%Y%m%d%H%M%S --format=%cd "$commit")
echo "$base.$time.g${commit:0:12}"

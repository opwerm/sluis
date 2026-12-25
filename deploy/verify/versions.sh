#!/usr/bin/env bash
# The two versions of the install tier (deploy/verify): the previous release, which the upgrade goes from and the downgrade to, and the
# release under test, which is a pre-release after it. The releases of this line are `v0.*` (ADR 0087). The previous release is the
# highest `v0.*` tag by version order (a pre-release sorts before its release); the release under test is made from it, whatever the
# CHANGELOG says about the real next tag, because the packages are built here for the test and published by no one:
#   v0.1.0-alpha.1  ->  0.1.0-alpha.2   a pre-release `-<word>.<n>` has its counter raised by one
#   v0.1.0          ->  0.1.1-alpha.1   a stable release gets the first alpha of its next patch
#
# While no `v0.*` tag exists, the previous release is v2.0.0-alpha.1, the one release this line published before its versions
# restarted, so that the upgrade and the downgrade go on being a test between two releases, and the release under test is the first of
# this line, so that a rehearsal takes the step that the first release takes.
#
#   versions.sh previous   2.0.0-alpha.1
#   versions.sh current    0.1.0-alpha.1
#   versions.sh step <previous> <under-test>   upgrade | downgrade: what the package managers do to go from the first to the second.
#   versions.sh repository <version>   the GitHub repository that published the release: v2.0.0-alpha.1 came out of truvity/sluis,
#                            every v0.* comes out of opwerm/sluis.
# The release under test is above the previous one, with one exception (ADR 0087): 2.0.0-alpha.1 is of the numbering before this
# line, so a 0.x release is reached from it by a downgrade. Any other lower version, and the same version, is refused.
#
# A tag that is not `v0.<n>.<n>` with an optional `-<word>.<n>` (a build metadata, a second hyphen) is left out of the choice. A `v1.*`
# tag is of the line of v1 and is never taken, and neither is a tag that is not on the history of HEAD.
set -euo pipefail
what=${1:?usage: versions.sh previous|current|step|repository}
last_2x=v2.0.0-alpha.1
if [ "$what" = repository ]; then # it reads no tag
    of=${2:?usage: versions.sh repository <version>}
    if [ "$of" = "${last_2x#v}" ]; then
        echo truvity/sluis
    elif [[ "$of" == 0.* ]]; then
        echo opwerm/sluis
    else
        echo "versions: no repository is known to have released $of" >&2
        exit 1
    fi
    exit 0
fi
if [ "$what" = step ]; then # it reads no tag
    from=${2:?usage: versions.sh step <previous> <under-test>}
    to=${3:?usage: versions.sh step <previous> <under-test>}
    [ "$from" != "$to" ] || { echo "versions: the release under test and the previous release are both $to" >&2; exit 1; }
    # As the package managers compare them: a pre-release after a tilde sorts below its release.
    if [ "$(printf '%s\n%s\n' "${from/-/\~}" "${to/-/\~}" | LC_ALL=C sort -V | tail -1)" = "${to/-/\~}" ]; then
        echo upgrade
    elif [ "$from" = "${last_2x#v}" ] && [[ "$to" == 0.* ]]; then
        echo downgrade
    else
        echo "versions: $to is not above the previous release $from" >&2
        exit 1
    fi
    exit 0
fi
# Only tags on the history of this line: the line of v1 has v0.* tags of its own from before its 1.0.0. A shallow clone cannot
# tell them apart, so it is refused.
if [ -n "$(git tag -l 'v0.*')" ] && [ "$(git rev-parse --is-shallow-repository)" != false ]; then
    echo "versions: this clone is shallow, so the releases of this line cannot be told from other tags: fetch the history" >&2
    exit 1
fi
tag=$(git tag --merged HEAD -l 'v0.*' | grep -E '^v0\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[A-Za-z]+\.[0-9]+)?$' | sed 's/-/~/' | LC_ALL=C sort -V | tail -1 | sed 's/~/-/' || true)
if [ -z "$tag" ] && git rev-parse --quiet --verify "refs/tags/$last_2x" >/dev/null; then
    tag=$last_2x
fi
[ -n "$tag" ] || { echo "versions: no v0.* release tag and no $last_2x in this clone: fetch the tags" >&2; exit 1; }
prev=${tag#v}
case "$what" in
previous) echo "$prev" ;;
current)
    if [ "$tag" = "$last_2x" ]; then
        echo 0.1.0-alpha.1
    elif [[ "$prev" =~ ^(.+)-([A-Za-z]+)\.([0-9]+)$ ]]; then
        echo "${BASH_REMATCH[1]}-${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
    elif [[ "$prev" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
        echo "${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))-alpha.1"
    else
        echo "versions: cannot make the next version of $prev" >&2
        exit 1
    fi ;;
*) echo "usage: versions.sh previous|current|step|repository" >&2; exit 2 ;;
esac

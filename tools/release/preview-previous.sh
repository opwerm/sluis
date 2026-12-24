#!/usr/bin/env bash
# Fetch the newest preview build that is older than this one, for the upgrade test of preview.yaml.
#
#   GH_TOKEN=... GITHUB_REPOSITORY=... tools/release/preview-previous.sh <version> <builds-dir>
#
# It looks at the last passed runs of preview.yaml for a push to main and puts the packages of the first older build it finds into
# <builds-dir>/<its version>. There may be none (the first build, or all of them expired): that is said and is no failure, because the
# packages of the last release are in the test too. An API that does not answer is a failure.
set -euo pipefail
version=${1:?usage: preview-previous.sh <version> <builds-dir>}
builds=${2:?usage: preview-previous.sh <version> <builds-dir>}
: "${GITHUB_REPOSITORY:?preview-previous: GITHUB_REPOSITORY is not set}"
api=repos/$GITHUB_REPOSITORY/actions
# In the first pull request the workflow is not on main yet, and then the list of its runs does not exist.
gh api "$api/workflows?per_page=100" --jq '.workflows[].path' | grep -qx '.github/workflows/preview.yaml' || { echo "preview-previous: no run of preview.yaml yet"; exit 0; }
older() { [ "$1" != "$version" ] && [ "$(printf '%s\n%s\n' "$1" "$version" | sed 's/-/~/' | LC_ALL=C sort -V | head -1)" = "${1/-/\~}" ]; }
for run in $(gh api "$api/workflows/preview.yaml/runs?event=push&status=success&branch=main&per_page=20" --jq '.workflow_runs[].id'); do
    for name in $(gh api "$api/runs/$run/artifacts" --jq '.artifacts[] | select(.expired | not) | .name | select(startswith("preview-packages-"))'); do
        v=${name#preview-packages-}
        older "$v" || continue
        gh run download "$run" --repo "$GITHUB_REPOSITORY" --name "$name" --dir "$builds"
        [ -f "$builds/$v/SHA256SUMS" ] || { echo "preview-previous: the artifact $name of run $run holds no build $v" >&2; exit 1; }
        echo "preview-previous: $v, of run $run"
        exit 0
    done
done
echo "preview-previous: no older preview build is kept"

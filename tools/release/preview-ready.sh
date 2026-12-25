#!/usr/bin/env bash
# Say whether the preview build of a commit may be published, and which run of preview.yaml made it.
#
#   GH_TOKEN=... GITHUB_REPOSITORY=... tools/release/preview-ready.sh <commit>
#
# The checks of main (light.yaml) and the build (preview.yaml) run beside each other for a push, and preview-publish.yaml asks this when
# either of them ends. The answer is one line on the standard output, `run=<id>`, and the id is there only when the newest run of BOTH for
# exactly this commit, on main and from a push, has succeeded, and that run of preview.yaml keeps `preview-repository`. An empty id is no
# failure: the other one still runs and will ask again, one of them failed, or the commit was not built. The standard error says which. An API that does not answer is a failure.
set -euo pipefail

sha=${1:-}
[[ "$sha" =~ ^[0-9a-f]{40}$ ]] || { echo "preview-ready: '$sha' is not a full commit id" >&2; exit 2; }
repo=${GITHUB_REPOSITORY:?preview-ready: GITHUB_REPOSITORY is not set}

id=
for workflow in light.yaml preview.yaml; do
    runs=$(gh api "repos/$repo/actions/workflows/$workflow/runs?head_sha=$sha&branch=main&event=push&per_page=50") ||
        { echo "preview-ready: the runs of $workflow for $sha could not be read" >&2; exit 1; }
    # A re-run keeps its run id and shows its last attempt.
    newest=$(jq -er --arg sha "$sha" '
        [.workflow_runs[] | select(.head_sha == $sha and .head_branch == "main" and .event == "push")]
        | sort_by(.created_at) | last | if . == null then "none none 0" else "\(.status) \(.conclusion) \(.id)" end' <<<"$runs") ||
        { echo "preview-ready: the runs of $workflow for $sha could not be parsed" >&2; exit 1; }
    read -r status conclusion id <<<"$newest"
    if [ "$status $conclusion" != "completed success" ]; then
        echo "preview-ready: not published now: $workflow for $sha is $status, $conclusion" >&2
        echo "run="
        exit 0
    fi
    [[ "$id" =~ ^[0-9]+$ ]] || { echo "preview-ready: '$id' is not the id of a run" >&2; exit 1; }
done
# A commit that was not built (preview-changed.sh) passes with no repository.
kept=$(gh api "repos/$repo/actions/runs/$id/artifacts?name=preview-repository" --jq '[.artifacts[] | select(.name == "preview-repository" and (.expired | not))] | length') ||
    { echo "preview-ready: the artifacts of run $id could not be read" >&2; exit 1; }
if [ "$kept" = 0 ]; then
    echo "preview-ready: not published now: run $id keeps no repository for $sha" >&2
    echo "run="
    exit 0
fi
echo "preview-ready: the checks and the build of $sha have passed" >&2
echo "run=$id"

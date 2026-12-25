#!/usr/bin/env bash
# Say whether a run of preview.yaml has to build the packages of the commit that is checked out.
#
#   GH_TOKEN=... GITHUB_REPOSITORY=... GITHUB_EVENT_NAME=... bash tools/release/preview-changed.sh
#
# The answer is one line on the standard output, `build=true` or `build=false`; the standard error says why. It is `false` only for a
# push to main where nothing that goes into the packages has changed since the newest build that is kept, and whose checks passed. It is
# compared with that build and not with the commit before the push: of the commits that wait only the newest is built, and a build can
# fail, so the commit before may never have been built. In every case of doubt, and when something cannot be read, the answer is `true`:
# a run that is not for a push, a run that is started again as a whole, and a day with no kept build.
set -euo pipefail
repo=${GITHUB_REPOSITORY:?preview-changed: GITHUB_REPOSITORY is not set}
api=repos/$repo/actions

build() {
    echo "preview-changed: build: $*" >&2
    echo "build=true"
    exit 0
}

[ "${GITHUB_EVENT_NAME:-}" = push ] || build "this run is not for a push"
[ "${GITHUB_RUN_ATTEMPT:-1}" = 1 ] || build "the run was started again"

# The newest kept build of main: when it was made, the run that made it, and its name, which ends in the commit.
kept=$(gh api --paginate "$api/artifacts?per_page=100" --jq '.artifacts[] | select(.expired | not)
    | select(.name | test("^preview-packages-[0-9]"))
    | select(.workflow_run.head_branch == "main" and .workflow_run.head_repository_id == .workflow_run.repository_id)
    | "\(.created_at) \(.workflow_run.id) \(.name)"') || build "the kept builds could not be read"
newest=$(printf '%s\n' "$kept" | LC_ALL=C sort -r | head -1)
[ -n "$newest" ] || build "no build is kept"
read -r _ run name <<<"$newest"
short=${name##*.g}
[[ "$short" =~ ^[0-9a-f]{12}$ ]] || build "'$name' names no commit"
base=$(git rev-parse --verify --quiet "$short^{commit}") || build "the commit of $name is not here"
git merge-base --is-ancestor "$base" HEAD || build "the commit of $name is not in the history of this one"

# A kept build that never reached the server must not stand for this commit: its run and the checks of its commit have passed.
passed=$(gh api "$api/runs/$run" --jq '.conclusion') || build "the run of $name could not be read"
[ "$passed" = success ] || build "the run of $name has not passed"
checks=$(gh api "$api/workflows/light.yaml/runs?head_sha=$base&branch=main&event=push&per_page=50" \
    --jq '[.workflow_runs[]] | sort_by(.created_at) | last | .conclusion') || build "the checks of $name could not be read"
[ "$checks" = success ] || build "the checks of the commit of $name have not passed"

files=$(git diff --name-only --no-renames "$base" HEAD) || build "the changes since $name could not be listed"
# What cannot go into a package is listed; every other file may. A shipped executable embeds a file of docs/ that is not a page, and
# the packages are made from docs/architecture/ (tools/workflows holds the list to what the code embeds).
while IFS= read -r file; do
    case "$file" in
        '') ;;
        docs/architecture/*) build "$file changed" ;;
        docs/*.md | docs/*.mdx | site/*) ;;
        .github/workflows/preview*) build "$file changed" ;;
        .github/workflows/*) ;;
        */*) build "$file changed" ;;
        *.md) ;;
        *) build "$file changed" ;;
    esac
done <<<"$files"

echo "preview-changed: nothing of the packages changed since $name" >&2
echo "build=false"

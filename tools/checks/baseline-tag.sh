#!/usr/bin/env bash
# The release a compatibility check compares with: it prints the tag, or nothing when there is no release yet.
#
#   - the releases of this line are the v0.* tags on the history of HEAD (ADR 0087). A v1.* tag is of the line of v1 and is never
#     taken, and neither are the v0.* tags that the line of v1 has from before its 1.0.0, which are not on this history;
#   - the newest stable tag v0.N.N when there is one; the pre-releases (v0.N.N-alpha.N) promise nothing between them
#     (ADR 0013), so a final release is always the baseline once it exists. Before the first one, the newest alpha is;
#   - while no v0.* tag exists, v2.0.0-alpha.1, the one release published before the versions restarted;
#   - a checkout that has none of these while the remote has some is an error, not a repository without releases: the checkout
#     did not fetch them (fetch-tags: true), and the check would say "not run" and pass for ever. Exit status 3.
#
# Used by `just audit-compat` and `just config-schema-compat`; tools/gen/configschema/baseline_test.go holds it to this.
set -euo pipefail
last_2x=v2.0.0-alpha.1
if [ -n "$(git tag --list 'v0.*')" ] && [ "$(git rev-parse --is-shallow-repository)" != false ]; then
    echo "::error::this checkout is shallow, so the releases of this line cannot be told from other tags: fetch the history (fetch-depth: 0)" >&2
    exit 3
fi
tags=$(git tag --merged HEAD --list 'v0.*' --sort=-v:refname)
if [ -z "$tags" ]; then
    if git rev-parse --quiet --verify "refs/tags/$last_2x" >/dev/null; then
        echo "$last_2x"
        exit 0
    fi
    if remote=$(git ls-remote --tags --refs origin 'v0.*' "$last_2x" 2>/dev/null) && [ -n "$remote" ]; then
        echo "::error::the remote has release tags (v0.* or $last_2x) and this checkout has none: fetch them (fetch-tags: true in actions/checkout)" >&2
        exit 3
    fi
    exit 0
fi
stable=$(grep -v -- '-' <<<"$tags" | head -n 1 || true)
if [ -n "$stable" ]; then
    echo "$stable"
else
    head -n 1 <<<"$tags"
fi

#!/usr/bin/env bash
# Run one of the two parts of the tests of the main Go module (`just check-code-go-tests <1|2>`). light.yaml runs the two parts
# as two jobs side by side. Together they run every test that `just go-test-main` runs, each one once, with the same flags.
#
#   go-test-part.sh 1|2
#
# The list is made from `go list ./...`, so a new package needs no line here:
#   - the packages of `first` run whole, in part 1;
#   - the packages of `halved` take too long for one part. Part 1 runs their tests whose name matches `cut` (go test -run),
#     part 2 runs the others (go test -skip). The two are exact opposites, so a new test runs in one of them by itself;
#   - every other package runs whole, in part 2.
# tools/ci/parts_test.go holds this.
set -euo pipefail

first=(tools/gen/units tools/release/pkgs)
halved=(actors/key/internal/keyd actors/session/internal/sessiond cli/sluis)
# About half of the time of each of the three.
cut='^Test(A|Config)'

part=${1:-}
case "$part" in
    1 | 2) ;;
    *) echo "usage: $0 1|2" >&2; exit 2 ;;
esac

module=$(go list -m)
listed=$(go list -tags sluis_test ./...)
[ -n "$listed" ] || { echo "::error::go list ./... found no package" >&2; exit 1; }

# A named package that is not there (a rename, a move) is an error, not a package that silently moves to the other part.
for p in "${first[@]}" "${halved[@]}"; do
    grep -qxF "$module/$p" <<<"$listed" || { echo "::error::$0 names $p, which go list ./... does not list" >&2; exit 1; }
done

halves=("${halved[@]/#/$module/}")
if [ "$part" = 1 ]; then
    whole=("${first[@]/#/$module/}")
    select=-run
else
    rest=$(grep -vxF -f <(printf "$module/%s\n" "${first[@]}" "${halved[@]}") <<<"$listed")
    mapfile -t whole <<<"$rest"
    select=-skip
fi

# The output of `just go-test-main`: without the lines of the tests that passed.
run() {
    go test -race -count=1 -v -tags sluis_test "$@" 2>&1 \
        | awk '!/^=== (RUN|PAUSE|CONT|NAME)/ && !/^[[:space:]]*--- PASS/ && !/^PASS$/'
}

# go test takes one -run and one -skip for all the packages of a command, so the halves are a command of their own. It runs
# beside the other one, and its output is printed after it.
log=$(mktemp)
trap 'rm -f "$log"' EXIT
echo "go-test-part $part: ${#whole[@]} whole packages; of ${halved[*]} the tests that $select '$cut' selects"
run "$select" "$cut" "${halves[@]}" >"$log" &
halves_pid=$!
status=0
run "${whole[@]}" || status=1
wait "$halves_pid" || status=1
cat "$log"
exit "$status"

#!/usr/bin/env bash
# Let Cargo see which sources did not change since the restored target/ was built.
#
# Cargo rebuilds a crate when one of its files is newer than the last build. A checkout writes every file anew, so a CI job
# with a restored target/ still compiled every crate of the workspace. These two commands compare contents instead:
#
#   record <file>  before the build of a run that saves target/: write the git tree of HEAD (the hash of each file and
#                  directory) to <file>, inside target/. The time of <file> lies before every output of this run and after every
#                  output of an earlier one.
#   apply <file>   in a run that does not save target/, after the restore and before the build: give each file and directory
#                  whose hash is the recorded one the time of <file>. The rest keeps the time of the checkout, which is newer
#                  than any output.
#
# So a file counts as old only if its content is what a run of main compiled. A run that saves a cache never runs `apply`: it
# compiles the whole workspace, so an error here cannot be carried from one cache to the next. A directory's hash covers all
# names below it, so a build script that watches a directory runs again when a file was added or removed.
set -euo pipefail

[ $# -eq 2 ] || { echo "usage: $0 record|apply <file>" >&2; exit 2; }
file=$2

case "$1" in
    record)
        mkdir -p "$(dirname "$file")"
        git ls-tree -r -t -z HEAD >"$file"
        ;;
    apply)
        if [ ! -s "$file" ]; then
            echo "source-times: no $file: every crate of the workspace is compiled"
            exit 0
        fi
        # A record is "<mode> <type> <hash>TAB<path>". A file that the job has already changed is not what its hash says.
        git diff --quiet HEAD || { echo "::warning::source-times: the checkout is modified: every crate is compiled"; exit 0; }
        same=$(mktemp)
        trap 'rm -f "$same"' EXIT
        LC_ALL=C comm -z -12 <(LC_ALL=C sort -z "$file") <(git ls-tree -r -t -z HEAD | LC_ALL=C sort -z) | cut -z -f2- >"$same"
        xargs -0 -r touch -h -c -r "$file" -- <"$same"
        echo "source-times: $(tr -cd '\0' <"$same" | wc -c) of $(git ls-tree -r -t -z HEAD | tr -cd '\0' | wc -c) files and directories are those of the restored build"
        ;;
    *)
        echo "usage: $0 record|apply <file>" >&2
        exit 2
        ;;
esac

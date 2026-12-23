#!/usr/bin/env bash
# The build archives on the disk of our own runners: the directories of one CI job (Go and Cargo files, target/) in one file.
#
#   save <name> <digest-file> <path>...      pack the paths, and write the archive's SHA-256 to <digest-file>
#   restore <name> <digest-file> <path>...   unpack the archive whose SHA-256 is in <digest-file>; the paths are emptied first
#   clear <path>...                          empty the paths, for a restore from GitHub's cache
#
# CI_ARCHIVE_DIR names the directory; a runner without it (GitHub's) has no archives.
#
# WHO MAY WRITE. Any job on such a runner can write any file in that directory, a pull request's too, so the directory is not
# trusted. The digest is: a run on main keeps it in GitHub's cache, and GitHub lets a pull request write only a cache that no
# run on main and no other pull request reads. The digest is checked on a private copy, before one byte is unpacked.
#
# A CACHE NEVER FAILS THE JOB. No archive, a wrong digest, a full disk: the command says so, and the job goes on without it.
# `restore` writes hit=true or hit=false to GITHUB_OUTPUT, `save` saved=true or saved=false.
set -euo pipefail

keep=2 # archives of one name on one node: a job that starts now may still hold the digest of the one before

usage() { echo "usage: $0 save|restore <name> <digest-file> <path>... | clear <path>..." >&2; exit 2; }
output() { echo "$1" | tee -a "${GITHUB_OUTPUT:-/dev/null}"; }
# Go makes its module cache read-only; without the chmod neither rm nor tar can replace a file there.
clear_paths() {
    local p
    for p in "$@"; do
        if [ -d "$p" ]; then chmod -R u+w "$p" && rm -rf "$p"; fi
    done
}

[ $# -ge 2 ] || usage
command=$1
shift
if [ "$command" = clear ]; then clear_paths "$@"; exit 0; fi
[ $# -ge 3 ] || usage
name=$1 digest_file=$2
shift 2
dir=${CI_ARCHIVE_DIR:-}

save() {
    local tmp digest
    [ -n "$dir" ] && [ -w "$dir" ] || { echo "archive: this runner keeps no archives"; return 1; }
    local paths=() p
    for p in "$@"; do if [ -e "$p" ]; then paths+=("$p"); fi; done
    [ ${#paths[@]} -gt 0 ] || { echo "archive: nothing to pack"; return 1; }
    tmp=$(mktemp "$dir/$name.XXXXXXXX.tmp") || return 1
    # A full name (-P), because the digest vouches for the content. The digest is that of the bytes written, not read back.
    if ! digest=$(tar --format=posix -P -cf - -- "${paths[@]}" | zstd -q -T0 | tee "$tmp" | sha256sum | cut -d' ' -f1); then
        rm -f "$tmp"
        return 1
    fi
    mv "$tmp" "$dir/$name-$digest.tar.zst" || return 1
    mkdir -p "$(dirname "$digest_file")"
    echo "$digest" >"$digest_file"
    echo "archive: $name: $(($(stat -c %s "$dir/$name-$digest.tar.zst") / 1048576)) MiB"
    # shellcheck disable=SC2012 # the names are ours: a name and a hash
    ls -1t "$dir/$name"-*.tar.zst | tail -n +$((keep + 1)) | xargs -r rm -f
}

restore() {
    local digest archive copy got
    [ -n "$dir" ] || { echo "archive: this runner keeps no archives"; return 1; }
    [ -s "$digest_file" ] || { echo "archive: no archive of main is known for this runner"; return 1; }
    digest=$(cat "$digest_file")
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || { echo "archive: the digest file holds no SHA-256"; return 1; }
    archive=$dir/$name-$digest.tar.zst
    [ -f "$archive" ] || { echo "archive: the archive of main is not on this runner"; return 1; }
    copy=$(mktemp) || return 1
    # shellcheck disable=SC2064 # the name of now
    trap "rm -f '$copy'" EXIT
    got=$(tee "$copy" <"$archive" | sha256sum | cut -d' ' -f1) || return 1
    if [ "$got" != "$digest" ]; then
        echo "::warning::archive: $name on this runner is not what main wrote (damaged, or written by another job); not used"
        rm -f "$archive"
        return 1
    fi
    clear_paths "$@" || return 1
    if ! zstd -q -d -c "$copy" | tar -P -xf -; then
        echo "::warning::archive: $name could not be unpacked; the job goes on without it"
        clear_paths "$@"
        return 1
    fi
    echo "archive: $name: $(($(stat -c %s "$copy") / 1048576)) MiB restored"
}

case "$command" in
    save) if save "$@"; then output saved=true; else output saved=false; fi ;;
    restore) if restore "$@"; then output hit=true; else output hit=false; fi ;;
    *) usage ;;
esac

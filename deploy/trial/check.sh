#!/usr/bin/env bash
# The check of the finished release file of the trial: pack.sh runs it on what it wrote, so the file that a release publishes
# is looked at, not only the one that the rehearsal tried. It unpacks the archive, holds the list of its files to the one
# below, finds every image pinned by a digest, and reads the two scripts with `sh -n`. It starts nothing.
#
#   deploy/trial/check.sh ARCHIVE
set -euo pipefail

archive=${1:?usage: check.sh ARCHIVE}
die() {
	echo "trial-check: $*" >&2
	exit 1
}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
tar -xzf "$archive" -C "$work"
name=$(basename "$archive" .tar.gz)
top=$work/$name
[ "$(ls -A "$work")" = "$name" ] && [ -d "$top" ] || die "the archive does not hold the one folder $name"

# Regular files and folders alone.
odd=$(cd "$top" && find . ! -type f ! -type d)
[ -z "$odd" ] || die "neither a file nor a folder: $odd"

read -r -d '' -a fixed <<'LIST' || true
Caddyfile LICENSE README.txt VERSION bootstrap.yaml clients release-images.txt sluis-trial
config/audit-catalogue.json config/policy.cedar config/key-plan.json config/boundary.json
console/index.html console/third-party-licences.txt
deploy/local/compose.release.yaml deploy/local/compose.yaml deploy/local/init.sh
deploy/trial/compose.idp.yaml deploy/trial/compose.trial.yaml idp/realm.json
tests/installations/local/exporter/destinations.json
LIST
for f in "${fixed[@]}"; do
	[ -s "$top/$f" ] || die "the archive lacks $f"
done
# Beside them: the other config documents, the assets of the console's pages.
while IFS= read -r f; do
	case " ${fixed[*]} " in *" $f "*) continue ;; esac
	case "$f" in
	config/*/*) ;;
	config/*.json | config/*.yaml | config/*.cedar | console/assets/*) continue ;;
	esac
	die "the archive holds a file that is not expected: $f"
done < <(cd "$top" && find . -type f | sed 's|^\./||')

# Every image by its digest: the release's list, and every `image:` of the compose files that is not one of that list.
[ -s "$top/release-images.txt" ] || die "release-images.txt is empty"
if grep -v '@sha256:[0-9a-f]\{64\}$' "$top/release-images.txt" | grep -q .; then die "release-images.txt holds an image without a digest"; fi
# shellcheck disable=SC2016 # the text of the compose file, not a variable of this shell
loose=$(cat "$top"/deploy/local/compose.release.yaml "$top"/deploy/trial/compose.*.yaml "$top"/deploy/local/compose.yaml |
	sed -n 's/^[[:space:]]*image:[[:space:]]*//p' | grep -v -e '@sha256:[0-9a-f]\{64\}' -e '\${SLUIS_IMAGE_' || true)
# (compose.yaml names the images that a build of the checkout makes; compose.release.yaml replaces each of those)
loose=$(printf '%s\n' "$loose" | grep -v '^sluis-local/' | grep . || true)
[ -z "$loose" ] || die "an image of a compose file is not pinned: $loose"

sh -n "$top/sluis-trial" || die "sluis-trial does not parse"
sh -n "$top/deploy/local/init.sh" || die "init.sh does not parse"
echo "trial-check: $name.tar.gz: the expected files, every image pinned, the scripts parse"

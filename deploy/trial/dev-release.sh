#!/usr/bin/env bash
# For people who work on the trial: a release directory from this checkout, to run deploy/trial/pack.sh and test.sh on before
# a release exists. It puts the executables of `deploy/local/build.sh` into images under the names and layouts of a release
# (deploy/release/Dockerfile.*), pushes them to a registry that it starts on the loopback address, and writes what pack.sh
# reads: metadata.json, release-images.txt, audit-catalogue.json and the archive of the console's pages. Nothing leaves this
# computer. The images are of this machine's architecture alone, and are not what a release publishes.
#
#   SLUIS_VERSION=<version> devbox run -- deploy/local/build.sh
#   devbox run -- just rqlite-fetch console-build
#   deploy/trial/dev-release.sh VERSION OUT [REGISTRY_NAME [PORT]]
#   docker rm -f REGISTRY_NAME          # when done: the registry and the images in it
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
version=${1:?usage: dev-release.sh VERSION OUT [REGISTRY_NAME [PORT]]}
mkdir -p "${2:?usage: dev-release.sh VERSION OUT [REGISTRY_NAME [PORT]]}"
out=$(cd "$2" && pwd)
registry=${3:-sluis-trial-registry}
port=${4:-15000}
case "$(uname -m)" in x86_64 | amd64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; *) echo "dev-release: unsupported machine" >&2 && exit 1 ;; esac
[ -x dist/local/bin/actors/key ] || { echo "dev-release: run deploy/local/build.sh first" >&2; exit 1; }
[ -s console/dist/index.html ] || { echo "dev-release: run 'just console-build' first" >&2; exit 1; }

docker inspect "$registry" >/dev/null 2>&1 ||
	docker run --detach --name "$registry" --publish "127.0.0.1:$port:5000" \
		registry:3@sha256:38907510915c3f1604c7e83d6ab602ab3020d092f73bdaed8696773693ff768c >/dev/null
for _ in $(seq 1 30); do
	curl -fs -o /dev/null "http://127.0.0.1:$port/v2/" && break
	sleep 1
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
: >"$out/release-images.txt"
for dockerfile in deploy/release/Dockerfile.*; do
	name=${dockerfile##*/Dockerfile.}
	ctx=$work/$name
	mkdir -p "$ctx/linux/$arch"
	if [ "$name" = vendor-rqlite ]; then
		install -m 0755 ".cache/rqlite/linux-$arch/rqlited" "$ctx/linux/$arch/rqlited"
		cp deploy/vendor/rqlite.LICENSE "$ctx/LICENSE"
	else
		# `COPY --chmod=0555 ${TARGETPLATFORM}/<file> /usr/libexec/sluis/<kind>/...`
		# shellcheck disable=SC2016 # the Dockerfile's own variable, as it is written there
		read -r file rel < <(sed -n 's|^COPY --chmod=0555 ${TARGETPLATFORM}/\([^ ]*\) /usr/libexec/sluis/\(.*\)$|\1 \2|p' "$dockerfile")
		# No driver of S3 runs in the trial or in the local installation, and deploy/local/build.sh may not make one.
		[ -x "dist/local/bin/$rel" ] || { echo "dev-release: skipping $name: dist/local/bin/$rel is not built"; continue; }
		install -m 0755 "dist/local/bin/$rel" "$ctx/linux/$arch/$file"
	fi
	tag=localhost:$port/sluis/$name:$version
	DOCKER_BUILDKIT=1 docker build --quiet --platform "linux/$arch" --build-arg "TARGETPLATFORM=linux/$arch" -t "$tag" -f "$dockerfile" "$ctx" >/dev/null
	digest=$(docker push "$tag" | sed -n 's/.*digest: \(sha256:[0-9a-f]\{64\}\).*/\1/p' | tail -1)
	[ -n "$digest" ] || { echo "dev-release: $tag gave no digest" >&2; exit 1; }
	echo "$tag@$digest" >>"$out/release-images.txt"
	docker image rm "$tag" >/dev/null # the registry holds it; the trial pulls it as it would from a release
done

printf '{"version": "%s"}\n' "$version" >"$out/metadata.json"
sed "s/\"release\": \"0\.0\.0\"/\"release\": \"$version\"/" tests/installations/local/config/audit-catalogue.json >"$out/audit-catalogue.json"
mkdir -p "$work/console/pages"
cp -R console/dist/. "$work/console/pages/"
tar -C "$work/console" -czf "$out/sluis-actor-console_${version}_linux_amd64.tar.gz" pages
echo "dev-release: $(grep -c . "$out/release-images.txt") images in localhost:$port and the files of the release in $out"

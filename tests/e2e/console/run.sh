#!/usr/bin/env bash
# The browser test of the console on an installation of its own, beside any other on the machine: a frozen copy of the tree, a Compose
# project, a port and an identity provider that nothing else uses. `just local-console-smoke` is the test itself, against the
# installation that runs; this makes one for it and takes it away.
#
#   tests/e2e/console/run.sh up | smoke | down | all        inside devbox: devbox run -- tests/e2e/console/run.sh all
#
# `up` starts the identity provider and the installation, and brings a changed tree to one that runs. `smoke` runs the test, `down`
# removes both and the copy; `all` is the three, and `down` also after a failure. Between `up` and `down` the installation stays, to
# look at it.
#
# Environment (each has a default):
#   SLUIS_CONSOLE_E2E_DIR       the copy (.cache/console-e2e)
#   SLUIS_CONSOLE_E2E_PROJECT   the Compose project and the tag of its images (sluis-console-e2e)
#   SLUIS_CONSOLE_E2E_PORT      the loopback port of the forwarder (29743)
#   SLUIS_CONSOLE_E2E_IDP_PORT  the port of the identity provider (28181), which is published on every address of the host, as start.sh says
#   SLUIS_CONSOLE_E2E_SUBNET    the project's network (10.99.219.0/24)
#   SLUIS_CONSOLE_SHOTS         a directory for the pictures of `smoke` (none are taken without it)
#   CARGO_TARGET_DIR, GOCACHE   as everywhere; without the first, Cargo builds everything in the copy
set -euo pipefail

root=$(cd "$(dirname "$0")/../../.." && pwd)
dir=${SLUIS_CONSOLE_E2E_DIR:-$root/.cache/console-e2e}
project=${SLUIS_CONSOLE_E2E_PROJECT:-sluis-console-e2e}
port=${SLUIS_CONSOLE_E2E_PORT:-29743}
idp_port=${SLUIS_CONSOLE_E2E_IDP_PORT:-28181}
subnet=${SLUIS_CONSOLE_E2E_SUBNET:-10.99.219.0/24}
[[ "$subnet" =~ ^[0-9]+\.[0-9]+\.[0-9]+\.0/24$ ]] || { echo "console: the subnet is $subnet, want <a>.<b>.<c>.0/24" >&2; exit 2; }

export COMPOSE_PROJECT_NAME=$project SLUIS_LOCAL_TAG=$project SLUIS_LOCAL_PORT=$port SLUIS_LOCAL_SUBNET=$subnet
export SLUIS_UPSTREAM_TARGET=${subnet%.0/24}.1:$idp_port SLUIS_IDP_NAME=$project-idp SLUIS_IDP_PORT=$idp_port
export SLUIS_KEYCLOAK_SECRETS=$dir/.cache/idp.env

# copy makes the copy and gives it the port of its identity provider, which the issuer names in the configuration.
copy() {
	mkdir -p "$dir/.cache"
	tar -C "$root" -c --exclude=./.git --exclude=./target --exclude=node_modules --exclude=./dist --exclude=./.cache --exclude=./console/dist . | tar -C "$dir" -x
	if [ -d "$root/.cache/rqlite" ] && [ ! -d "$dir/.cache/rqlite" ]; then cp -r "$root/.cache/rqlite" "$dir/.cache/"; fi
	sed -i "s/127\.0\.0\.1:8180/127.0.0.1:$idp_port/" "$dir/tests/installations/local/config/upstream.json"
	sed -i "s/TCP-LISTEN:8180/TCP-LISTEN:$idp_port/; s/\"127.0.0.1\", \"8180\"/\"127.0.0.1\", \"$idp_port\"/" "$dir/deploy/local/compose.yaml"
	! grep -n '127\.0\.0\.1:8180\|TCP-LISTEN:8180\|"8180"' "$dir/tests/installations/local/config/upstream.json" "$dir/deploy/local/compose.yaml" ||
		{ echo "console: the copy still names the port 8180" >&2; exit 1; }
}

up() {
	copy
	# A new identity provider has new secrets, and an installation that runs would keep the old ones.
	if [ "$(docker inspect -f '{{.State.Running}}' "$SLUIS_IDP_NAME" 2>/dev/null)" != true ]; then
		(cd "$dir" && just local-idp "$SLUIS_KEYCLOAK_SECRETS")
	fi
	(cd "$dir" && just local-up)
}

smoke() {
	[ -d "$dir/deploy" ] || { echo "console: there is no copy in $dir: run up first" >&2; exit 1; }
	# The test is the one of the tree, and the installation is the one of the copy.
	# 75: containers of others came or went, and the browser dropped its calls. The test clears what it left, so it can run again.
	local rc
	for _ in 1 2 3 4 5; do
		rc=0
		(cd "$root" && SLUIS_CONSOLE_E2E_CA=$dir/.cache/local/ca/ca.pem just local-console-smoke) || rc=$?
		[ "$rc" = 75 ] || return "$rc"
	done
	return "$rc"
}

down() {
	[ -d "$dir/deploy" ] || return 0
	(cd "$dir" && just local-down) || true
	docker rm -f "$SLUIS_IDP_NAME" >/dev/null 2>&1 || true
	# By name: another project's images can have the same id under a tag of its own.
	docker images --format '{{.Repository}}:{{.Tag}}' --filter "reference=sluis-local/*:$SLUIS_LOCAL_TAG" | xargs -r docker rmi >/dev/null || true
	rm -rf "${dir:?}"
}

case "${1:-}" in
up | smoke | down) "$1" ;;
all)
	trap down EXIT
	up
	smoke
	;;
*) sed -n '2,20p' "$0" >&2; exit 2 ;;
esac

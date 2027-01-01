#!/usr/bin/env bash
# The deny matrix against the local installation (WP-29). `just local-deny` runs it.
#
# It starts a Compose project of its own (default name sluis-deny, with its own image names and its own host port), so a
# `just local-up` project on the same machine is left alone: it never stops or removes a container, volume or image that
# is not its own. It builds the probe, runs the matrix (go run ./tests/deny) and removes its own project, its volumes, its
# images and its state, whatever the result. The exit status is the matrix's: 0 with no violation, 1 with any.
#
# Inputs from the environment, as for `just local-up` (never from the repository):
#   SLUIS_UPSTREAM_TARGET    host:port of the upstream identity provider
#   SLUIS_KEYCLOAK_SECRETS   a file with SLUIS_LOCAL_CLIENT_SECRET (default: $SLUIS_BUILD_DIR/keycloak-secrets.env)
#   SLUIS_DENY_PROJECT       the Compose project (default sluis-deny)
#   SLUIS_DENY_PORT          the loopback port of the forwarder (default 18443)
#   SLUIS_DENY_SUBNET        a subnet for the project's network (default: the one Docker picks). Set it when the host's
#                            firewall lets only some subnets reach the upstream, for example SLUIS_DENY_SUBNET=10.99.0.0/24
#   SLUIS_DENY_KEEP=1        leave the project up afterwards (remove it yourself with `docker compose -p <name> down -v`)
#   SLUIS_DENY_REPORT        write the report to this file as well
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
project=${SLUIS_DENY_PROJECT:-sluis-deny}
case "$project" in sluis-local) echo "deny: sluis-local is the project of 'just local-up'; pick another name" >&2; exit 2 ;; esac
state=.cache/deny
seed=$state/seed
work=$state/work
image=$project/probe:dev
host=sluis.dev.local.test
export SLUIS_LOCAL_SEED=$root/$seed
export SLUIS_LOCAL_PORT=${SLUIS_DENY_PORT:-18443}

[ -n "${SLUIS_UPSTREAM_TARGET:-}" ] || { echo "deny: SLUIS_UPSTREAM_TARGET is not set; source the run.env of the build" >&2; exit 1; }
secrets=${SLUIS_KEYCLOAK_SECRETS:-${SLUIS_BUILD_DIR:+$SLUIS_BUILD_DIR/keycloak-secrets.env}}
[ -n "${secrets:-}" ] && [ -r "$secrets" ] || { echo "deny: SLUIS_KEYCLOAK_SECRETS does not name a readable file" >&2; exit 1; }

# The same project file as `just local-up`, with its image names moved under this project's name, so that building here
# cannot retag the images of another project. The paths stay relative to deploy/local.
mkdir -p "$work"
sed "s#sluis-local/#$project/#g; s#^name: .*#name: $project#" deploy/local/compose.yaml >"$work/compose.yaml"
# The profile `certificate` starts ca too, the add-on that the core runs without (tools/gen/compose): the matrix probes every
# actor that the project file can run, so that the add-on's sockets and its own row are enforced as the core's are.
compose=(docker compose --project-directory deploy/local -p "$project" -f "$work/compose.yaml" --profile certificate)
if [ -n "${SLUIS_DENY_SUBNET:-}" ]; then
	printf 'networks:\n  default:\n    ipam:\n      config:\n        - subnet: %s\n' "$SLUIS_DENY_SUBNET" >"$work/network.yaml"
	compose+=(-f "$work/network.yaml")
fi

cleanup() {
	if [ "${SLUIS_DENY_KEEP:-}" = 1 ]; then
		echo "deny: project $project left up; remove it with: docker compose -p $project down --volumes --remove-orphans" >&2
		return
	fi
	"${compose[@]}" down --volumes --remove-orphans >/dev/null 2>&1 || true
	docker image ls --format '{{.Repository}}:{{.Tag}}' | grep "^$project/" | xargs -r docker image rm >/dev/null 2>&1 || true
	rm -rf "$state"
}
trap cleanup EXIT

# The state of the run: as deploy/local/local.sh prepare, below .cache/deny. Nothing is echoed.
mkdir -p "$seed/config" "$seed/ca" "$seed/credentials/store"
go run ./tools/harness/ca -dir "$state/ca" -host "$host"
cp "$state/ca/ca.pem" "$state/ca/leaf.pem" "$state/ca/leaf.key" "$seed/ca/"
# The policy binds the test users by their sub (REQ-SUBJ-044). Nobody signs in here and the realm is empty, so each user
# gets a random UUID that no account has, and the bindings bind nobody.
go run ./tools/harness/upstream-subjects -config tests/installations/local/config -unbound -out "$state/subjects"
go run ./tools/harness/config-seed -config tests/installations/local/config -bootstrap tests/installations/local/bootstrap.yaml \
	-out "$seed/config" -bootstrap-out "$seed/bootstrap.yaml" -subjects "$state/subjects"
(
	set +x
	umask 077
	set -a
	# shellcheck disable=SC1090
	. "$secrets"
	set +a
	[ -n "${SLUIS_LOCAL_CLIENT_SECRET:-}" ] || { echo "deny: the secrets file has no SLUIS_LOCAL_CLIENT_SECRET" >&2; exit 1; }
	# The names are derived by the secret source (ADR 0066): `<segment>--<id>` of the secret kind.
	printf '%s' "$SLUIS_LOCAL_CLIENT_SECRET" >"$seed/credentials/store/upstream-secret--workforce"
	for c in dev example-app; do
		head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=' >"$state/client-$c"
		cp "$state/client-$c" "$seed/credentials/store/installation-client-secret--$c"
	done
)
chmod -R go-rwx "$state/ca" "$seed/credentials"
chmod 0644 "$seed/ca/ca.pem" "$seed/ca/leaf.pem"

# The executables and the images of the installation, then the project.
deploy/local/build.sh
mkdir -p dist/local/rqlite
case "$(uname -m)" in x86_64 | amd64) a=amd64 ;; *) a=arm64 ;; esac
[ -x ".cache/rqlite/linux-$a/rqlited" ] || { echo "deny: no rqlited; run 'just rqlite-fetch'" >&2; exit 1; }
install -m 0755 ".cache/rqlite/linux-$a/rqlited" dist/local/rqlite/rqlited

# The pages of the console, which its front reads once, at its start: without them it ends, is started again for ever and has
# no row in the matrix. Built as `just local-up` builds them (deploy/local/local.sh, pages), but into the state of this run, so
# that dist/local/console of a `just local-up` project is left alone. SLUIS_CONSOLE_BUNDLE names another directory.
if [ -z "${SLUIS_CONSOLE_BUNDLE:-}" ]; then
	export SLUIS_CONSOLE_BUNDLE=$root/$state/pages
	(cd console && yarn install --immutable >/dev/null && yarn build "$SLUIS_CONSOLE_BUNDLE" >/dev/null) || { echo "deny: the pages of the console did not build; run 'just console-build'" >&2; exit 1; }
	# The front runs as another user.
	chmod -R u=rwX,go=rX "$SLUIS_CONSOLE_BUNDLE"
fi
[ -r "$SLUIS_CONSOLE_BUNDLE/index.html" ] || { echo "deny: SLUIS_CONSOLE_BUNDLE has no index.html" >&2; exit 1; }

# What `build` and `up` would download: the base image of the build and the images that are not built here. A download that
# fails is tried again (tools/ci/retry.sh).
# shellcheck source=tools/ci/retry.sh
. tools/ci/retry.sh
theirs=$("${compose[@]}" config --images | grep -v "^$project/" | sort -u)
# shellcheck disable=SC2046,SC2086 # one image on each word
retry_pull $(sed -n 's/^FROM \([^ ]*\).*/\1/p' deploy/local/Dockerfile) $theirs
"${compose[@]}" build
"${compose[@]}" up -d --wait --wait-timeout 180 || {
	echo "deny: the project did not become healthy" >&2
	"${compose[@]}" ps --all >&2 || true
	exit 1
}

# The probe: one static binary on the same base as every other executable (deploy/local/Dockerfile).
ctx=$state/probe-ctx
mkdir -p "$ctx"
case "$a" in amd64) goarch=amd64 ;; *) goarch=arm64 ;; esac
CGO_ENABLED=0 GOOS=linux GOARCH=$goarch go build -trimpath -o "$ctx/probe" ./tests/deny/probe
docker build -q -f deploy/local/Dockerfile --build-arg BINARY=probe -t "$image" "$ctx" >/dev/null

# The matrix is the Go test TestDenyMatrix (REQ-DATA-066, REQ-KEYS-044, REQ-ISO-090), so that the run that CI makes is
# a test that names what it verifies; `go run ./tests/deny` runs the same matrix by hand.
# A `-run` that matched nothing would pass with no test run, so the output must show the test itself passing.
out=$state/go-test.out
SLUIS_DENY_RUN_PROJECT=$project SLUIS_DENY_RUN_IMAGE=$image go test -count=1 -timeout 20m -v -run '^TestDenyMatrix$' ./tests/deny | tee "$out"
grep -q -- '^--- PASS: TestDenyMatrix ' "$out" || { echo "deny: TestDenyMatrix did not run and pass" >&2; exit 1; }

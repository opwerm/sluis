#!/usr/bin/env bash
# The OpenID Foundation conformance suite against the running local installation (docs/standards/conformance.md):
#
#   devbox run -- just local-conformance            (after `just local-up`, with SLUIS_KEYCLOAK_SECRETS as for the smokes)
#
# It starts the suite (tests/conformance/compose.yaml: release v5.3.4, its MongoDB and nginx, every image pinned by digest), runs
# the plans of tests/conformance/expected.yaml with alice signing in where the suite asks a person to (runner), judges each module
# against the table, and then runs the gate: the Go tests that name the requirements the suite is the proof of
# (tests/conformance/runner/gate_test.go). It needs Docker and an Internet route to registry.gitlab.com and Docker Hub for the
# images, and no account. Exit 1 on any difference from the table, or on a gate test that fails or skips.
#
# The plan bclogout needs a way from sluis to the suite, for the logout token. In the local installation session has no network.
# So for the time of the run, and only when that plan runs, session is started again on the project's network, and trusts one CA
# made for the run; at the end it is started again as it was (`deploy/local/local.sh logout-window` and `logout-window-end`). A
# relay gives the suite a name there (compose.local.yaml). No check of the product is changed: it delivers to https only, and
# checks the certificate. An installation that was started with variables of its own (SLUIS_LOCAL_IMAGES, SLUIS_LOCAL_TAG and the
# like) needs the same ones here.
#
# Inputs, from the environment (none of them in the repository):
#   SLUIS_KEYCLOAK_SECRETS  the identity provider's secrets file, as for `just local-up` (alice's password and one-time key)
#   COMPOSE_PROJECT_NAME    the installation's Compose project (default sluis-local)
#   SLUIS_LOCAL_PORT        the loopback port of the installation's forwarder (default 8443)
#   SLUIS_OIDF_PORT         the loopback port of the suite (default 8453; the suite's own address stays :8443 inside)
#   SLUIS_OIDF_SUBNET       a subnet for the suite's network, where the host's firewall lets only some through (default: Docker's)
#   SLUIS_OIDF_OUT          where results go (default .cache/conformance): results.json, the suite's export of each plan, suite.log
#   SLUIS_OIDF_PLANS        run these plans of the table only (a partial run; the gate then does not run)
#
# Against another installation that already runs (no Compose project of sluis is needed):
#   SLUIS_E2E_HOST          its host name (default sluis.dev.local.test, the local one)
#   SLUIS_E2E_FRONT         address:port of its HTTPS forwarder (default 127.0.0.1:$SLUIS_LOCAL_PORT); elsewhere an IP address
#                           that a container reaches, on port 443
#   SLUIS_E2E_CA            the PEM file of its CA (default .cache/local/ca/ca.pem)
# This script gives another installation no way to the suite, so its plan bclogout ends in a TIMEOUT: name the other plans in
# SLUIS_OIDF_PLANS, or make https://oidf-suite.local.test:8443 reach the suite from there, with a certificate it trusts.
#
# The secrets of the three confidential clients of the certification plans, never printed. For the local installation they are
# read from the files `just local-up` keeps (.cache/local/client-<id>); another installation's must be given:
#   SLUIS_E2E_OIDF_CLIENT_SECRET   the secret of oidf-confidential
#   SLUIS_E2E_OIDF_CLIENT2_SECRET  the secret of oidf-confidential-2
#   SLUIS_E2E_OIDF_LOGOUT_SECRET   the secret of oidf-logout
# The suite keeps them, so its exports of the plans (the .zip files among the results) hold them: keep those as you keep the
# secrets.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
here=tests/conformance
project=${COMPOSE_PROJECT_NAME:-sluis-local}
out=${SLUIS_OIDF_OUT:-.cache/conformance}
suite_port=${SLUIS_OIDF_PORT:-8453}
forwarder=${SLUIS_E2E_FRONT:-127.0.0.1:${SLUIS_LOCAL_PORT:-8443}}
ca=${SLUIS_E2E_CA:-.cache/local/ca/ca.pem}
host=${SLUIS_E2E_HOST:-sluis.dev.local.test}
remote=
[ "$host" = sluis.dev.local.test ] || remote=1
[ -r "$ca" ] || { echo "conformance: $ca is missing; run \`just local-up\` first" >&2; exit 1; }
: "${SLUIS_KEYCLOAK_SECRETS:?conformance: SLUIS_KEYCLOAK_SECRETS does not name the secrets file of the identity provider}"
if [ -n "$remote" ]; then
	# The suite's container asks port 443 of the address itself: no relay, and its own loopback is not this host's.
	front_ip=${forwarder%:*}
	front_ip=${front_ip#[}
	front_ip=${front_ip%]}
	case $forwarder in
	127.* | localhost:* | \[::1\]:*) echo "conformance: SLUIS_E2E_FRONT=$forwarder is a loopback address, which the suite's container cannot reach; give the installation's IP address, port 443" >&2; exit 1 ;;
	*:443) ;;
	*) echo "conformance: SLUIS_E2E_FRONT=$forwarder: with SLUIS_E2E_HOST the front must be on port 443" >&2; exit 1 ;;
	esac
else
	docker network inspect "${project}_default" >/dev/null 2>&1 || { echo "conformance: the network ${project}_default is missing; run \`just local-up\` first" >&2; exit 1; }
	# A variable that is set wins over the file; a missing file is left to the runner, which names the variable it needs.
	if [ -z "${SLUIS_E2E_OIDF_CLIENT_SECRET:-}" ] && [ -r .cache/local/client-oidf-confidential ]; then
		SLUIS_E2E_OIDF_CLIENT_SECRET=$(<.cache/local/client-oidf-confidential)
	fi
	if [ -z "${SLUIS_E2E_OIDF_CLIENT2_SECRET:-}" ] && [ -r .cache/local/client-oidf-confidential-2 ]; then
		SLUIS_E2E_OIDF_CLIENT2_SECRET=$(<.cache/local/client-oidf-confidential-2)
	fi
	if [ -z "${SLUIS_E2E_OIDF_LOGOUT_SECRET:-}" ] && [ -r .cache/local/client-oidf-logout ]; then
		SLUIS_E2E_OIDF_LOGOUT_SECRET=$(<.cache/local/client-oidf-logout)
	fi
	export SLUIS_E2E_OIDF_CLIENT_SECRET SLUIS_E2E_OIDF_CLIENT2_SECRET SLUIS_E2E_OIDF_LOGOUT_SECRET
fi

export SLUIS_OIDF_SUITE_NETWORK=${project}-oidf
export SLUIS_OIDF_PORT=$suite_port
case $ca in
/*) export SLUIS_OIDF_CA=$ca ;;
*) export SLUIS_OIDF_CA=$root/$ca ;;
esac
export SLUIS_OIDF_USER="$(id -u):$(id -g)"
trust=$(mktemp -d)
tls=
export SLUIS_OIDF_TRUSTSTORE=$trust
compose=(docker compose -p "${project}-oidf" -f "$here/compose.yaml")
if [ -n "$remote" ]; then
	export SLUIS_E2E_HOST=$host SLUIS_OIDF_FRONT_IP=$front_ip
	compose+=(-f "$here/compose.remote.yaml")
else
	tls=$(mktemp -d)
	export SLUIS_OIDF_NETWORK=${project}_default SLUIS_OIDF_TLS=$tls
	compose+=(-f "$here/compose.local.yaml")
fi

mkdir -p "$out"
window= # session has its way to the suite
cleanup() {
	if [ -n "$window" ] && ! deploy/local/local.sh logout-window-end; then
		echo "::error::session still has a network; run 'deploy/local/local.sh logout-window-end', or 'just local-up'" >&2
	fi
	"${compose[@]}" logs --no-color >"$out/suite.log" 2>&1 || true
	"${compose[@]}" --profile tools down -v --remove-orphans >/dev/null 2>&1 || true
	docker network rm "$SLUIS_OIDF_SUITE_NETWORK" >/dev/null 2>&1 || true
	rm -rf "$trust" ${tls:+"$tls"}
}
trap cleanup EXIT

docker network rm "$SLUIS_OIDF_SUITE_NETWORK" >/dev/null 2>&1 || true
docker network create ${SLUIS_OIDF_SUBNET:+--subnet "$SLUIS_OIDF_SUBNET"} "$SLUIS_OIDF_SUITE_NETWORK" >/dev/null
if [ -z "$remote" ]; then
	# The suite's certificate for the name that sluis delivers logout tokens to, from a CA that lives as long as the run.
	go run ./tools/harness/ca -dir "$tls" -host oidf-suite.local.test
	chmod 0644 "$tls/ca.pem" # session reads it as a uid of its own
fi
# The images come from two registries: a download that fails is tried again (tools/ci/retry.sh). All are pinned by digest.
# shellcheck source=tools/ci/retry.sh
. tools/ci/retry.sh
retry "${compose[@]}" --profile tools pull --quiet
# The JDK's trust store of the suite's image, with the harness CA added: the suite trusts the installation's forwarder.
"${compose[@]}" --profile tools run --rm truststore
"${compose[@]}" up -d
# The suite takes longer to start than session, so the first restart costs the run no time.
case "$remote,${SLUIS_OIDF_PLANS:-bclogout}," in
,*bclogout,*)
	window=1
	deploy/local/local.sh logout-window "$tls/ca.pem"
	;;
esac

CGO_ENABLED=0 go build -o dist/local/oidf-runner ./tests/conformance/runner
status=0
dist/local/oidf-runner run -suite "https://127.0.0.1:$suite_port" -forwarder "$forwarder" -ca "$ca" \
	-secrets "$SLUIS_KEYCLOAK_SECRETS" -table "$here/expected.yaml" -out "$out" ${SLUIS_OIDF_PLANS:+-plans "$SLUIS_OIDF_PLANS"} || status=1

if [ -n "${SLUIS_OIDF_PLANS:-}" ]; then
	echo "conformance: a partial run (${SLUIS_OIDF_PLANS}); the gate did not run" >&2
	exit "$status"
fi

# The gate: the tests that name the requirements. A test that skips proves nothing, so a skip fails here as a failure does.
echo
echo "== the gate (tests/conformance/runner/gate_test.go)"
SLUIS_OIDF_RESULTS=$(realpath "$out")/results.json go test -count=1 -tags sluis_test -json ./tests/conformance/runner >"$out/gate.json" || status=1
echo "gate: $(jq -s '[.[] | select(.Action == "pass" and .Test != null)] | length' "$out/gate.json") tests passed"
skips=$(jq -r 'select(.Action == "skip" and .Test != null) | .Test' "$out/gate.json")
fails=$(jq -r 'select(.Action == "fail" and .Test != null) | .Test' "$out/gate.json")
if [ -n "$skips" ]; then echo "::error::gate tests that skipped (a skip proves nothing):" >&2; echo "$skips" >&2; status=1; fi
if [ -n "$fails" ]; then echo "::error::gate tests that failed:" >&2; echo "$fails" >&2; fi
# Every test that carries a requirement tag must have passed: a tag whose test was renamed, or did not run, is no proof.
tagged=$(awk '/^\/\/ verifies:/ { v = 1; next } v && /^func Test/ { sub(/\(.*/, "", $2); print $2; v = 0; next } !/^\/\// { v = 0 }' "$here/runner/gate_test.go")
[ -n "$tagged" ] || { echo "::error::no test of gate_test.go carries a verifies: tag" >&2; status=1; }
for t in $tagged; do
	if [ "$(jq -r --arg t "$t" 'select(.Action == "pass" and .Test == $t) | .Test' "$out/gate.json")" != "$t" ]; then
		echo "::error::the gate test $t did not pass" >&2
		status=1
	fi
done
exit "$status"

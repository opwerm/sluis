#!/usr/bin/env bash
# The test of how `sluis-trial` finds out that the computer does not reach the trial, against stand-ins on 127.0.0.1:
# one that answers, and one that accepts a connection and never answers, as a published port does when its container is
# routed elsewhere. It starts no trial and makes no network. Needs Docker, node and openssl. deploy/trial/test.sh runs it.
#
#   deploy/trial/reach-test.sh
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
port=${SLUIS_TRIAL_REACH_PORT:-19643}
idp_port=$((port + 1))
work=$(mktemp -d)
holders=()
let_go() {
	[ "${#holders[@]}" -eq 0 ] || kill "${holders[@]}" 2>/dev/null || true
	wait 2>/dev/null || true
	holders=()
}
trap 'let_go; rm -rf "$work"' EXIT
fail() {
	echo "trial-reach-test: FAILED: $*" >&2
	exit 1
}

image=$(awk '$1 == "image:" && $2 ~ /^caddy@sha256:/ { print $2; exit }' "$root/deploy/local/compose.yaml")
[ -n "$image" ] || fail "the compose file names no image of the forwarder"
docker image inspect "$image" >/dev/null 2>&1 || docker pull --quiet "$image" >/dev/null

# The functions, as the script has them.
sed -n '/^# ---- does the computer reach it/,/^# ---- compose/p' "$root/deploy/trial/sluis-trial" >"$work/reach.sh"
grep -q '^check_reach()' "$work/reach.sh" || fail "sluis-trial has no check_reach where this test looks for it"

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 1 -subj /CN=sluis.dev.localhost \
	-keyout "$work/key.pem" -out "$work/cert.pem" >"$work/openssl.log" 2>&1 || fail "no certificate for the stand-in"

# stand_in PORT https|http|silent
stand_in() {
	node -e '
		const fs = require("node:fs");
		const [port, kind, dir] = process.argv.slice(1);
		const ok = (q, s) => s.end("ok");
		const server =
			kind === "https" ? require("node:https").createServer({ key: fs.readFileSync(dir + "/key.pem"), cert: fs.readFileSync(dir + "/cert.pem") }, ok)
			: kind === "http" ? require("node:http").createServer(ok)
			: require("node:net").createServer(() => {});
		server.listen(Number(port), "127.0.0.1", () => console.log("listening"));
	' "$1" "$2" "$work" >"$work/stand-in-$1.log" &
	holders+=("$!")
	for _ in $(seq 1 100); do
		! grep -q listening "$work/stand-in-$1.log" || return 0
		sleep 0.1
	done
	fail "no stand-in could listen on port $1"
}

# check: runs `check_reach 2` as `up` does, and prints its text when it fails.
check() {
	# shellcheck disable=SC2016 # the inner shell expands these
	timeout 60 sh -c '
		set -eu
		here=$1 port=$2 idp_port=$3 project=sluis-trial-reach-test
		say() { printf "%s\n" "$*"; }
		issuer_url() { printf "https://sluis.dev.localhost:%s" "$port"; }
		. "$4"
		check_reach 2 || { unreachable_text; exit 3; }
	' sh "$root" "$port" "$idp_port" "$work/reach.sh" 2>&1
}

# unreached ADDRESS: the check fails, names ADDRESS and the two commands.
unreached() {
	rc=0
	out=$(check) || rc=$?
	[ "$rc" -eq 3 ] || fail "expected '$1' not to answer, got exit $rc: $out"
	grep -qF "$1 does not answer" <<<"$out" || fail "the message does not name $1: $out"
	grep -qF './sluis-trial down --delete-data' <<<"$out" || fail "the message does not say how to remove: $out"
	grep -qF "SLUIS_TRIAL_PORT=$port SLUIS_TRIAL_IDP_PORT=$idp_port SLUIS_TRIAL_NAME=sluis-trial-reach-test SLUIS_TRIAL_SUBNET=10.20.30.0/24 ./sluis-trial up" <<<"$out" ||
		fail "the message does not say how to start again: $out"
}

stand_in "$port" https
stand_in "$idp_port" http
out=$(check) || fail "two addresses that answer were refused: $out"
[ -z "$out" ] || fail "the check of two addresses that answer said: $out"
let_go

stand_in "$port" silent
stand_in "$idp_port" http
unreached "https://sluis.dev.localhost:$port/healthz"
let_go

stand_in "$port" https
stand_in "$idp_port" silent
unreached "http://127.0.0.1:$idp_port/realms/sluis-test/.well-known/openid-configuration"

echo "trial-reach-test: passed"

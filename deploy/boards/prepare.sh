#!/usr/bin/env bash
# Make the seed that `boards.sh deploy` puts on the boards: the plain config documents, the bootstrap file, and the
# credentials of the config documents' items. `just boards-prepare`. No configuration is signed: a board trusts the
# documents for the path that delivers them (a directory only root writes).
#
# The state is below .cache/boards and is never committed: the credentials, and the seed itself. Nothing is echoed.
#
# The config is the local installation's (tests/installations/local/config) with the names of the boards' installation
# in place of the local ones. A replacement that matches nothing fails, so the two cannot drift apart unseen.
#
# The KeyPlan lists the wrapping keys that may receive a wrap (ADR 0006, "Who may receive a wrap"). A board's key is made at
# its first start, so the list comes from the file $state/recipients that `just boards-recipients` writes after the first
# deploy (see deploy/boards/boards.sh). Without the file the KeyPlan lists nobody. The same run of `boards-recipients` writes
# $state/slot-map, each board's slot map entry as its key@ check prints it, which the KeyPlan carries so that a board's
# peers can release its PIN (ADR 0006, "Touch and PIN"); the boards' KeyPlan names the pin-release purpose (slot 87).
#
# Input, from the environment and never from the repository:
#   SLUIS_BOARDS_X509_INTERMEDIATE  1 adds the key of the boundary's X.509 intermediate (slot 9c) to the KeyPlan and turns the
#                                  token certificate on in the Boundary (`"token_certificate": true`), which is what the
#                                  intermediate is for until the PKI add-on; unset, the plan does not list it and the
#                                  certificate stays off, as in the core, and the deploy leaves ca out (boards.sh, stage)
#   SLUIS_UPSTREAM_CLIENT_BOARDS   the OpenID Connect client of the boards' upstream (the run.env of the build;
#                                  default sluis-boards)
set -euo pipefail

cd "$(git rev-parse --show-toplevel)"
state=${SLUIS_BOARDS_STATE:-.cache/boards}
seed=$state/seed
src=tests/installations/local/config
host=sluis.dev.boards.test
client=${SLUIS_UPSTREAM_CLIENT_BOARDS:-sluis-boards}
[[ "$client" =~ ^[A-Za-z0-9._-]+$ ]] || { echo "prepare: refusing the client id" >&2; exit 2; }

rm -rf "$state/config" "$seed"
mkdir -p "$state/config" "$seed/config" "$seed/credentials"
chmod 0700 "$state"
cp "$src"/* "$state/config/"

# replace FILE OLD NEW: a literal replacement that must change the file.
replace() {
	local f=$state/config/$1 t
	grep -qF -- "$2" "$f" || { echo "prepare: $1 no longer holds '$2'; update deploy/boards/prepare.sh" >&2; exit 1; }
	t=$(mktemp)
	OLD=$2 NEW=$3 awk '{ while ((i = index($0, ENVIRON["OLD"])) > 0) $0 = substr($0, 1, i - 1) ENVIRON["NEW"] substr($0, i + length(ENVIRON["OLD"])); print }' "$f" >"$t"
	cat "$t" >"$f"
	rm -f "$t"
}
replace boundary.json "https://sluis.dev.local.test" "https://$host"
replace front-host.json "https://sluis.dev.local.test" "https://$host"
replace front-host.json '"rp_id": "local.test"' "\"rp_id\": \"$host\""
replace audit-log.json "sluis.local.test/" "sluis.boards.test/"
replace upstream.json '"client_id": "sluis-local"' "\"client_id\": \"$client\""

# The boards' KeyPlan names the pin-release purpose (slot 87), which the local installation's does not. The key of the boundary's
# X.509 intermediate (ADR 0024, "The hand-off"), at slot 9c, is added only when asked: key@ makes a key on the card at its next
# start for every purpose the KeyPlan lists, so the board run adds it deliberately (deploy/boards/handoff.sh,
# docs/runtimes/local.md, "A board's intermediate"). The local installation's own source does not list it. The same switch turns
# the token certificate on, which the core leaves off (decision X1 A; ADR 0006, "The token certificate"): the check of the set
# refuses the switch without the intermediate, and an intermediate without the switch certifies nothing. The copy is changed
# structurally (config-seed -edit): a purpose that is already listed, or a source of another shape, fails.
edit=(-purpose '{"purpose": "pin-release", "algorithm": "ES384", "slot": "87"}')
if [ "${SLUIS_BOARDS_X509_INTERMEDIATE:-}" = 1 ]; then
	edit+=(-purpose '{"purpose": "x509-intermediate", "algorithm": "ES384", "slot": "9c"}' -token-certificate)
fi
go run ./tools/harness/config-seed -edit -config "$state/config" "${edit[@]}"

recipients=()
[ ! -s "$state/recipients" ] || recipients=(-recipients "$state/recipients")
# The policy binds the test users by their sub (REQ-SUBJ-044). M1 on the boards signs nobody in (the upstream's secret
# below is a placeholder too), so each user gets a random UUID that no account has, and the bindings bind nobody.
go run ./tools/harness/upstream-subjects -config "$state/config" -unbound -out "$state/subjects"
[ ! -s "$state/slot-map" ] || recipients+=(-slot-map "$state/slot-map")
go run ./tools/harness/config-seed -config "$state/config" -bootstrap tests/installations/local/bootstrap.yaml \
	-out "$seed/config" -bootstrap-out "$seed/bootstrap.yaml" -subjects "$state/subjects" "${recipients[@]}"

# The credentials of the items of the config documents (the store's credential driver serves them), under the names the
# source derives (ADR 0066: `<segment>--<id>` of the secret kind). The two client secrets are random and kept across runs in
# $state/client-<id>. The upstream's client secret is a random placeholder: M1 needs no upstream, and the real secret goes in
# by the person who wires the upstream (M2), not through this script.
(
	umask 077
	mkdir -p "$seed/credentials/sluis-drv-store-credential"
	for c in installation-client-secret--dev:client-dev installation-client-secret--example-app:client-example-app upstream-secret--workforce:upstream-workforce; do
		name=${c%%:*} kept=$state/${c#*:}
		[ -s "$kept" ] || head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=' >"$kept"
		cp "$kept" "$seed/credentials/sluis-drv-store-credential/$name"
	done
)
echo "prepare: the KeyPlan lists $(awk '/^[^#[:space:]]/ { n++ } END { print n + 0 }' "$state/recipients" 2>/dev/null || echo 0) wrap recipients and $(awk '/^[^#[:space:]]/ { n++ } END { print n + 0 }' "$state/slot-map" 2>/dev/null || echo 0) slot map entries"
echo "prepare: seed in $seed ($(find "$seed/config" -name '*.jws' | wc -l) plain documents, the bootstrap file, $(find "$seed/credentials" -type f | wc -l) credentials)"

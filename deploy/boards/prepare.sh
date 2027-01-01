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
# The AuditLog of the seed is a pattern: `boards.sh deploy` writes each board its own, with the board's node name in the id and
# the origin, and a board that has a log keeps its name.
#
# The KeyPlan lists the pairs that may receive a wrap (ADR 0006, "Who may receive a wrap"). A board's pair is made at its
# first start, so the list comes from the files $state/recipients and $state/pairs that `just boards-recipients` writes after
# the first deploy (see deploy/boards/boards.sh). Without them the KeyPlan lists no board. The same run of `boards-recipients` writes
# $state/slot-map, each board's slot map entry as its key@ check prints it, which the KeyPlan carries so that a board's
# peers can release its PIN (ADR 0006, "Touch and PIN"); the boards' KeyPlan names the pin-release purpose (slot 87).
#
# The BackupPlan gets the pairs of $state/backup-pairs, which the operator writes before the first run: one line
# `restore PAIR` and one line `recovery PAIR`, each a public pair as `store restore pair` prints it. The recovery pair is
# listed in the KeyPlan too, so that data keys are wrapped for it. A missing pair stops the run before it changes anything,
# and so does the state of an installation from before the pairs (form-lib.sh).
#
# Input, from the environment and never from the repository:
#   SLUIS_BOARDS_X509_INTERMEDIATE  1 adds the key of the boundary's X.509 intermediate (slot 9c) to the KeyPlan and turns the
#                                  token certificate on in the Boundary (`"token_certificate": true`), which is what the
#                                  intermediate is for until the PKI add-on; unset, the plan does not list it and the
#                                  certificate stays off, as in the core, and the deploy leaves ca out (boards.sh, stage)
#   SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS  1 sets `remove_unlisted_wraps` in the KeyPlan: key@ then DELETES the wraps of the
#                                  data keys for pairs that the plan does not list, and only an archive brings them back
#                                  (docs/operations/pairs.md). Set it when every board runs with the new plan. It
#                                  is never remembered: a later prepare without it makes a plan that deletes nothing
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
# shellcheck source=deploy/boards/form-lib.sh
. deploy/boards/form-lib.sh
refuse_older_installation "$state" || exit 1
# The switch deletes key material, so it is refused, before anything is removed, wherever it was perhaps not meant.
remove=${SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS:-}
case "$remove" in
'') ;;
1)
	if ! grep -q '^[^#[:space:]]' "$state/recipients" 2>/dev/null; then
		echo "prepare: SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS needs a plan that lists the boards; run 'just boards-recipients' first. Nothing was changed." >&2
		exit 1
	fi
	;;
*)
	echo "prepare: SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS is '$remove', want 1 or unset. Nothing was changed." >&2
	exit 2
	;;
esac
# The plans need a pair for every board of the installation and the BackupPlan's pairs, before anything is removed.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
: >"$work/node-keys"
if [ -s "$state/recipients" ]; then
	missing=$(missing_pairs "$state/recipients" "$state/recipients.boards" "$state/pairs")
	if [ -n "$missing" ]; then
		echo "prepare: the KeyPlan lists the pair of every board of the installation, and there is none for:" >&2
		printf '%s\n' "$missing" | sed 's/^/prepare:   /' >&2
		echo "prepare: nothing was changed. Run 'just boards-recipients' with that board in SLUIS_BOARDS." >&2
		exit 1
	fi
	while IFS= read -r i; do
		case "$i" in '' | \#*) continue ;; esac
		while IFS= read -r owner; do
			pair_of "$owner" "$i" "$state/pairs" >>"$work/node-keys"
		done < <(awk -F= -v i="$i" '$1 !~ /^#/ && $2 == i { print $1 }' "$state/recipients.boards")
	done <"$state/recipients"
fi
if ! { grep -q '^restore ' "$state/backup-pairs" && grep -q '^recovery ' "$state/backup-pairs"; } 2>/dev/null; then
	echo "prepare: the BackupPlan needs $state/backup-pairs with the lines 'restore PAIR' and 'recovery PAIR'; make each pair with 'store restore pair --out FILE', keep the files away from the boards, and write the public pairs there. Nothing was changed." >&2
	exit 1
fi
awk '$1 == "recovery" { print $2 }' "$state/backup-pairs" >"$work/recovery-keys"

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

# config-seed computes the labels of the KeyPlan's recipients itself.
recipients=(-recovery-keys "$work/recovery-keys" -backup-keys "$state/backup-pairs")
[ ! -s "$work/node-keys" ] || recipients+=(-node-keys "$work/node-keys")
[ -z "$remove" ] || recipients+=(-remove-unlisted-wraps)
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
printf 'pair\n' >"$state/key-form"
[ -z "$remove" ] || echo "prepare: with this KeyPlan key@ DELETES the wraps for pairs that it does not list; put it on every board"
echo "prepare: the KeyPlan lists $(awk '/^[^#[:space:]]/ { n++ } END { print n + 0 }' "$state/recipients" 2>/dev/null || echo 0) wrap recipients of the boards and $(awk '/^[^#[:space:]]/ { n++ } END { print n + 0 }' "$state/slot-map" 2>/dev/null || echo 0) slot map entries"
echo "prepare: seed in $seed ($(find "$seed/config" -name '*.jws' | wc -l) plain documents, the bootstrap file, $(find "$seed/credentials" -type f | wc -l) credentials)"

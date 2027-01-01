#!/usr/bin/env bash
# The local installation (docs/runtimes/local.md): prepare its state, build its images, start it, report on it, stop it.
#
#   deploy/local/local.sh up | down | status | logs [service...] | reseed | tamper | handoff | handoff-check | keyset-check
#   deploy/local/local.sh owns | restore-window | restore plan|apply FROM KEY SHA384 [FLAG...] | restore-maker LABEL | restore-end
#   deploy/local/local.sh key-check [--node N] [--wraps] | lose-node | new-node | list-recipient LABEL PAIR [LOST_LABEL] | vkey
#   deploy/local/local.sh list-recovery-key PAIR [GONE_PAIR] | remove-unlisted-wraps
#   deploy/local/local.sh add-node N | stop-node N | start-node N | cut-off-node N | drop-node N | least-generation N | declaration FILE
#   deploy/local/local.sh logout-window CA_PEM | logout-window-end
#
# The line before the last is for a stolen node among several (`just local-lost-node-smoke withdrawn`). `add-node` starts key@
# with a key store of its own, store@ and signer once more as node-N (N from 2) beside node-1, with volumes and a config folder of
# their own on the one rqlite, and lists the node in the KeyPlan with the slot map of all nodes: `key-check --node N` asks its key@.
# The containers of node-N are <service>-N; everything else of the installation stays with node-1. `cut-off-node` ends what the
# config source gives to a node: its folder stays as it is. `drop-node` takes a node out of the KeyPlan and sets
# `remove_unlisted_wraps`; `least-generation` names a generation of the KV store dev there; `declaration` puts FILE into the config
# source of every node that is not cut off.
#
# The last line is for the conformance suite (tests/conformance/run.sh). session@ has no network here, so it can tell no client
# of a sign-out. `logout-window` starts it again on the project's network, with CA_PEM (a file of certificates that every uid
# can read) as its trust roots, and `logout-window-end` starts it again as it was. Nothing else of the project changes, and no
# data is lost: the sessions are in the store. Both refuse a project whose containers this checkout did not make.
#
# The third and fourth lines are for a lost node (`just local-lost-node-smoke`). `key-check` prints what `key check` says in the running
# key@; with --wraps it also counts the data keys that lack a wrap. `lose-node` DELETES the containers and every volume: the
# keys, the stores, the archives and the audit log. What the run keeps in $state stands for what is not on the node: the
# config and secret sources. `new-node` then starts, on empty volumes, the drivers of key@ and of the audit transport, starts
# key@ once with store@ stopped and prints what `key check` says. `list-recipient` adds a node to the KeyPlan (and takes a
# lost one out) and seeds the config again; `list-recovery-key` lists a backup recovery key (and takes an earlier one out).
# PAIR is a public pair of an ML-KEM-1024 and a P-384 key in base64url without padding, and LABEL its label, as `key check`
# prints them (ADR 0101, docs/reference/signed-config.md). `vkey` gives the indexer the verifier key of the log that the new
# node's writer made. `remove-unlisted-wraps` is the step after a pair left the KeyPlan (docs/operations/pairs.md): where
# `key-check --wraps` finds no data key that lacks a wrap, it publishes the KeyPlan with `remove_unlisted_wraps`, by which key@
# DELETES every wrap for or by a pair that the plan does not list, and waits until none is left. Only an archive that was made
# before brings them back. The run keeps the switch.
#
# A run from before the pairs, whose keys are P-384 keys alone, is refused by every command but down, status, logs and owns.
#
# Those of the second line are a restore (ADR 0089, docs/operations/restore.md). `restore-window` stops every service
# but the engine, the store drivers, the config and secret sources and the audit transport, DELETES what the durable and
# the temp store hold and exporter@'s job state, and starts the durable driver with --allow-restore. The keys, the backup
# archives and the audit log stay. `restore` runs `store restore` with FROM (a folder that holds <boundary>/<archive>) and
# KEY (the private key of a recipient, a test key). `restore-maker` names the pair whose wraps key@ opens until it has made its own:
# the one that prepared the document of the restore. `restore-end` takes --allow-restore away and starts everything. All refuse a
# project whose containers this checkout did not make; `owns` only says whether it is this checkout's.
#
# Run it from the repository root, inside devbox, through the Justfile: `devbox run -- just local-up`.
#
# Inputs, from the environment and never from the repository:
#   SLUIS_UPSTREAM_TARGET    host:port of the upstream identity provider, which the sidecar of the adapter forwards to
#   SLUIS_KEYCLOAK_SECRETS   a file with SLUIS_LOCAL_CLIENT_SECRET, and the realm's bootstrap administrator
#                            (KC_BOOTSTRAP_ADMIN_USERNAME and _PASSWORD) to read the test users' sub (default:
#                            $SLUIS_BUILD_DIR/keycloak-secrets.env)
#   SLUIS_LOCAL_PORT         the loopback port of the forwarder (default 8443)
#   COMPOSE_PROJECT_NAME     the Compose project (default sluis-local); a second project on one machine sets this, a
#                            SLUIS_LOCAL_PORT and a SLUIS_LOCAL_TAG of its own, so that it leaves the first alone
#   SLUIS_LOCAL_TAG          the tag of the images this project builds (default dev)
#   SLUIS_LOCAL_IMAGES       build (default): build the executables and the images from this checkout; release: run the
#                            images of a release, pulled from the registry, and build nothing. The release needs
#                            SLUIS_LOCAL_VERSION (the version of the release, 2.0.0-alpha.1, without the v) or
#                            SLUIS_RELEASE_IMAGES (the release-images.txt of the release, a file or an https URL, which pins
#                            every image by its digest); SLUIS_IMAGE_PREFIX moves the namespace from ghcr.io/opwerm/sluis.
#                            It also needs SLUIS_RELEASE_CATALOGUE, the audit-catalogue.json of the release (a file or an https
#                            URL), which the harness seeds in place of the catalogue of this checkout (release 0.0.0): the
#                            writer refuses the records of a release newer than its catalogue
#   SLUIS_LOCAL_SUBNET       the subnet of the project's network (default: a free /24 of 10.99.0.0/16, chosen from the project
#                            name and kept while the project's network exists; see default_subnet). Set it where the
#                            host's firewall lets only some subnets reach the upstream
#   SLUIS_CONSOLE_BUNDLE     the directory with the pages of the console (default: built from console/ into dist/local/console)
#   SLUIS_LOCAL_CLI          the sluis command-line tool the hand-off runs (default dist/local/bin/cli/sluis, which the build
#                            makes; a run from published images takes it from the release archive)
#   SLUIS_LOCAL_PRESET       unset or empty (default): the core, with the token certificate off, no intermediate, no hand-off
#                            and no ca; `certificate`: the opt-in preset that turns the token certificate on (below). `up`
#                            keeps the preset of the run in $state/preset, and handoff, handoff-check and keyset-check read it
#   SLUIS_LOCAL_OUTSIDE      unset or empty (default): no outside address; `1`: the outside variant (compose.outside.yaml): the
#                            Boundary declares `edge: cloudflare`, entry has the edge connector's socket, and a stand-in
#                            connector listens on SLUIS_LOCAL_OUTSIDE_PORT (default 8444), and for the tests on
#                            SLUIS_LOCAL_OUTSIDE_RAW_PORT (default 8445). `up` keeps it in $state/outside for every later command
# The state of a run (the CA, the config documents, the subjects of the test users, the credentials, the
# throwaway root and the hand-off files) is below .cache/local and is deleted by `down`; the volumes go with it. No
# configuration is signed: the documents are plain, and the config volume is root's and read-only to the services.
#
# The KeyPlan lists the pairs that may receive a wrap of a data key (ADR 0006, "Who may receive a wrap"), and the pair of
# key@ is made at the first start, so `up` has two phases. The first start seeds the KeyPlan with an empty list
# and starts key@ with what it needs. No actor can have a data key yet (key@ makes none for a pair that is not listed), so
# the rest waits. Then `up` asks key@ for its public pair (`key check`), keeps it in $state/node-keys,
# seeds the KeyPlan again with it, puts the document in the config volume and waits until key@ sees its pair in the list.
# Then it starts everything else. A later `up` of the same run seeds the list at once and has one phase. The committed
# source, tests/installations/local/config/key-plan.json, never holds a pair or a label.
#
# With the preset `certificate`, `up` then hands the boundary's intermediate off (docs/runtimes/local.md, "The hand-off"): the
# real `sluis key request` against key@, a throwaway root made for the run certifies the request (tools/harness/certifier, which stands in for
# ritueel), and the real `sluis key install` checks the answer against the root list and the root's pin and installs it
# through key@. `handoff` runs the same steps again and changes nothing: the request, the certificate and the install
# are all kept. `handoff-check` runs them again and fails if anything was made, issued or installed anew.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
cd "$root"
# A download of an image that fails is tried again.
# shellcheck source=tools/ci/retry.sh
. tools/ci/retry.sh
state=.cache/local
seed=$state/seed
export SLUIS_LOCAL_SEED=$root/$seed
# ca is an add-on and runs only under the Compose profile `certificate` (tools/gen/compose): the core leaves the token certificate
# off and runs without it (decision X1 A; ADR 0044; decision W2 A and #1895 for this installation). The preset `certificate` turns the
# certificate on in the copy of the Boundary it seeds (config_source), so `up` names the profile only under the preset. down,
# status and logs always name it, so that they see a ca that a run with the preset started.
preset=${SLUIS_LOCAL_PRESET:-}
case "$preset" in
'' | certificate) ;;
*) echo "local: SLUIS_LOCAL_PRESET is '$preset', want certificate or nothing (the core)" >&2; exit 2 ;;
esac
# older_run says whether the state is of a run whose keys are P-384 keys alone: $state/key-form says another form than `pair`,
# or the run is from before that file. Nothing of such a run can be opened, so every command that would act on it stops here,
# before anything is written.
older_run() {
	if [ -s "$state/key-form" ]; then
		[ "$(<"$state/key-form")" != pair ]
	else
		[ -s "$state/preset" ] || [ -s "$state/recipients" ]
	fi
}
case "${1:-}" in
'' | down | status | logs | owns) ;;
*)
	if older_run; then
		echo "local: the keys of this run are of the older form (P-384 keys alone), which this release does not open: run 'just local-down' and make a new run" >&2
		exit 1
	fi
	;;
esac
compose=(docker compose -f deploy/local/compose.yaml)
# `restore-end` starts services, as `up` does, under the preset of the run.
if [ "${1:-}" = restore-end ]; then
	preset=$(cat "$state/preset" 2>/dev/null || true)
	if [ "$preset" = certificate ]; then compose+=(--profile certificate); fi
elif [ "${1:-}" != up ] || [ "$preset" = certificate ]; then
	compose+=(--profile certificate)
fi
# The images: built from this checkout, or the images of a release (deploy/local/compose.release.yaml replaces them).
images_mode=${SLUIS_LOCAL_IMAGES:-build}
exec_key=/sluis
case "$images_mode" in
build) ;;
release)
	compose+=(-f deploy/local/compose.release.yaml)
	exec_key=/usr/libexec/sluis/actors/key
	;;
*) echo "local: SLUIS_LOCAL_IMAGES is '$images_mode', want build or release" >&2; exit 2 ;;
esac
# The outside variant: `up` takes it from the environment, every other command from the state of the run.
outside=${SLUIS_LOCAL_OUTSIDE:-}
case "$outside" in
'' | 1) ;;
*) echo "local: SLUIS_LOCAL_OUTSIDE is '$outside', want 1 or nothing" >&2; exit 2 ;;
esac
if [ "${1:-}" != up ]; then
	outside=$(cat "$state/outside" 2>/dev/null || true)
fi
if [ "$outside" = 1 ]; then compose+=(-f deploy/local/compose.outside.yaml); fi
# The nodes that `add-node` made: a Compose file for each, which every command reads, so that `down` takes them too.
one_node=("${compose[@]}")
for f in "$state"/node-*.yaml; do
	[ ! -s "$f" ] || compose+=(-f "$f")
done

# release_pins exports one variable per image of release-images.txt (SLUIS_RELEASE_IMAGES), each set to the image's
# reference with its digest, which compose.release.yaml reads. Every line is `<repository>:<tag>@sha256:<digest>`.
release_pins() {
	local src=${SLUIS_RELEASE_IMAGES:-} list line repo name n=0
	[ -n "$src" ] || return 0
	case "$src" in
	https://*) list=$(curl --fail --silent --show-error --location "$src") || { echo "local: $src could not be read" >&2; return 1; } ;;
	*) [ -r "$src" ] || { echo "local: SLUIS_RELEASE_IMAGES=$src is not a readable file" >&2; return 1; }; list=$(<"$src") ;;
	esac
	while IFS= read -r line; do
		[ -n "$line" ] || continue
		[[ "$line" =~ ^[a-z0-9./:_-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}$ ]] || { echo "local: '$line' is not <repository>:<tag>@sha256:<digest>" >&2; return 1; }
		repo=${line%%@*}
		repo=${repo%:*}
		name=${repo##*/}
		export "SLUIS_IMAGE_${name//-/_}=$line"
		n=$((n + 1))
	done <<<"$list"
	[ "$n" -gt 0 ] || { echo "local: $src lists no image" >&2; return 1; }
	# Every image the project runs must be pinned: a variable left unset would fall back to the tag, and the project would
	# run some images by digest and the rest by tag without a word.
	local want var missing=()
	want=$(grep -o 'SLUIS_IMAGE_[A-Za-z0-9_]*' deploy/local/compose.release.yaml | grep -v '^SLUIS_IMAGE_PREFIX$' | sort -u)
	for var in $want; do
		[ -n "${!var:-}" ] || missing+=("$var")
	done
	if [ "${#missing[@]}" -gt 0 ]; then
		echo "local: $src does not pin ${missing[*]}; every image the project runs must be in it" >&2
		return 1
	fi
}
if [ "$images_mode" = release ]; then
	if [ -n "${SLUIS_RELEASE_IMAGES:-}" ]; then
		release_pins
	else
		echo "local: WARNING: SLUIS_RELEASE_IMAGES is not set, so every image is pulled by the tag SLUIS_LOCAL_VERSION=${SLUIS_LOCAL_VERSION:-} and not pinned by digest; a tag can move" >&2
	fi
fi

# release_version prints the version of the release whose images run: the tag of the images that are pinned by digest
# (release_pins exports one SLUIS_IMAGE_<name> for each; every image of a release has the same tag), or, when nothing is pinned,
# SLUIS_LOCAL_VERSION, the tag the images are pulled by. Pinned images that disagree among themselves, or with a
# SLUIS_LOCAL_VERSION that is also set, are refused: the catalogue must be for the images that actually run.
release_version() {
	local var ref tag v="" pinned=""
	for var in $(env | cut -d= -f1 | grep '^SLUIS_IMAGE_' || true); do
		[ "$var" != SLUIS_IMAGE_PREFIX ] || continue
		ref=${!var}
		[ -n "$ref" ] || continue
		tag=${ref%@*}
		tag=${tag##*:}
		if [ -n "$pinned" ] && [ "$pinned" != "$tag" ]; then
			echo "local: the pinned images carry two versions, $pinned and $tag ($var)" >&2
			return 1
		fi
		pinned=$tag
	done
	if [ -n "$pinned" ] && [ -n "${SLUIS_LOCAL_VERSION:-}" ] && [ "$pinned" != "$SLUIS_LOCAL_VERSION" ]; then
		echo "local: SLUIS_LOCAL_VERSION is $SLUIS_LOCAL_VERSION but the pinned images are $pinned" >&2
		return 1
	fi
	v=${pinned:-${SLUIS_LOCAL_VERSION:-}}
	[[ "$v" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || { echo "local: the version of the release is '$v'; set SLUIS_LOCAL_VERSION (2.0.0-alpha.1, without the v)" >&2; return 1; }
	printf '%s' "$v"
}

# release_catalogue puts the audit catalogue of the release at $1, in place of the catalogue of this checkout. The emitters of a
# release report its version in every record, and the writer refuses a record of a release newer than its catalogue
# (REQ-AUDIT-146); the committed catalogue names 0.0.0. The release ships audit-catalogue.json (a file or an https URL in
# SLUIS_RELEASE_CATALOGUE), and the harness puts it here as the operator's pipeline delivers it in production. A catalogue for
# another version than the images' is refused.
release_catalogue() {
	local dest=$1 src=${SLUIS_RELEASE_CATALOGUE:-} want got
	[ -n "$src" ] || { echo "local: SLUIS_LOCAL_IMAGES=release needs SLUIS_RELEASE_CATALOGUE, the audit-catalogue.json of the release: the catalogue of this checkout names release 0.0.0, and the writer refuses the records of a newer release" >&2; return 1; }
	want=$(release_version) || return 1
	case "$src" in
	https://*) curl --fail --silent --show-error --location --output "$dest" "$src" || { echo "local: $src could not be read" >&2; return 1; } ;;
	*) [ -r "$src" ] || { echo "local: SLUIS_RELEASE_CATALOGUE=$src is not a readable file" >&2; return 1; }; cp "$src" "$dest" ;;
	esac
	got=$(jq -r '.default.release // empty' "$dest" 2>/dev/null) || { echo "local: the catalogue is not the JSON document of an AuditCatalogue" >&2; return 1; }
	[ "$got" = "$want" ] || { echo "local: the catalogue is for the release '$got', the project runs '$want'" >&2; return 1; }
}

root_dir=$state/root         # the throwaway root; its key is in $root_dir/private and is never mounted into a container
handoff_dir=$state/handoff   # requests/ and answers/ of the hand-off
handoff_stem=dev-x509-intermediate

# cidr_range prints the first and last address of an IPv4 CIDR as integers.
cidr_range() {
	local ip=${1%/*} bits=${1#*/} a b c d lo
	IFS=. read -r a b c d <<<"$ip"
	lo=$(((a << 24) | (b << 16) | (c << 8) | d))
	lo=$((lo & (0xFFFFFFFF << (32 - bits) & 0xFFFFFFFF)))
	echo "$lo $((lo | (0xFFFFFFFF >> bits)))"
}

# host_routes prints the destinations of the host's IPv4 routes in every table, one a line, as CIDRs. A VPN keeps its
# routes in a table of its own that is consulted before the main one, so `ip route show` alone would miss them. The
# type word some routes start with (blackhole, unreachable, ...) is dropped and a bare address is a /32.
host_routes() {
	ip -4 route show table all 2>/dev/null | awk '{
		f = $1
		if (f ~ /^(blackhole|unreachable|prohibit|throw|local|broadcast|multicast|unicast|anycast|nat)$/) f = $2
		if (f ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) f = f "/32"
		print f
	}' || true
}

# default_subnet prints the subnet of the project's network when SLUIS_LOCAL_SUBNET is not set. Docker's own pick is the
# next free 172.x /16, which a host firewall may drop (measured on one workstation: the whole of 172.20.0.0/14 was dropped
# on the way to a service on the host's own address, so the upstream adapter stayed unhealthy), and two projects must not
# share it. So: the subnet of the project's network when it exists (a second `up` keeps it), else the first /24 of
# 10.99.0.0/16, counted from a number made of the project name, that no Docker network and no route of the host overlaps.
default_subnet() {
	local project=${COMPOSE_PROJECT_NAME:-sluis-local} have used="" start i cand lo hi ulo uhi u overlap
	have=$(docker network inspect "${project}_default" --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null | tr ' ' '\n' | grep -m1 '^[0-9.]*/[0-9]*$' || true)
	if [ -n "$have" ]; then echo "$have"; return; fi
	used="$(docker network ls -q 2>/dev/null | xargs -r docker network inspect --format '{{range .IPAM.Config}}{{.Subnet}} {{end}}' 2>/dev/null || true) $(host_routes)"
	start=$(($(printf '%s' "$project" | cksum | cut -d' ' -f1) % 256))
	for i in $(seq 0 255); do
		cand=10.99.$(((start + i) % 256)).0/24
		read -r lo hi <<<"$(cidr_range "$cand")"
		overlap=no
		for u in $used; do
			[[ $u =~ ^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/[0-9]+$ ]] || continue
			read -r ulo uhi <<<"$(cidr_range "$u")"
			if [ "$lo" -le "$uhi" ] && [ "$ulo" -le "$hi" ]; then overlap=yes; break; fi
		done
		if [ "$overlap" = no ]; then echo "$cand"; return; fi
	done
	echo "local: no free /24 in 10.99.0.0/16; set SLUIS_LOCAL_SUBNET" >&2
	return 1
}

# Only the commands that create containers (`up`, `tamper`, the restore commands and the others of this list) give the network
# its subnet; down, status and logs read the project.
case "${1:-}" in
up | tamper | restore | restore-window | restore-end | new-node | list-recipient | list-recovery-key | remove-unlisted-wraps | vkey | logout-window | logout-window-end | \
	add-node | drop-node | least-generation | declaration)
	subnet=${SLUIS_LOCAL_SUBNET:-$(default_subnet)}
	mkdir -p "$state"
	printf 'networks:\n  default:\n    ipam:\n      config:\n        - subnet: %s\n' "$subnet" >"$state/network.yaml"
	compose+=(-f "$state/network.yaml")
	;;
esac
host=sluis.dev.local.test
audit_host=sluis-audit.dev.local.test
console_host=sluis-console.dev.local.test

need_env() {
	[ -n "${SLUIS_UPSTREAM_TARGET:-}" ] || { echo "local: SLUIS_UPSTREAM_TARGET (the upstream's host:port) is not set; source the run.env of the build" >&2; exit 1; }
	secrets=${SLUIS_KEYCLOAK_SECRETS:-${SLUIS_BUILD_DIR:+$SLUIS_BUILD_DIR/keycloak-secrets.env}}
	[ -n "${secrets:-}" ] && [ -r "$secrets" ] || { echo "local: SLUIS_KEYCLOAK_SECRETS does not name a readable file" >&2; exit 1; }
}

# config_source copies the config sources to $state/config and adds to the copy what only this run has. The core gets the
# RS256 purpose in the KeyPlan: discovery lists RS256, which OpenID Connect Discovery requires, only while that key exists, and
# the conformance run judges it (tests/conformance). The preset `certificate` gets instead the key of the boundary's
# intermediate (the hand-off, below) and the Boundary's switch of the token certificate, which the committed source leaves off
# as the core does (decision X1 A of 2026-11-18) and the preset turns on, because it runs ca and checks the x5c chain
# (keyset-check); it gets no RS256 key, whose chain nothing here has measured. The copy is changed structurally (config-seed
# -edit), never the committed source, which is shared with the boards' prepare (deploy/boards/prepare.sh), which seeds a plan of
# its own; a purpose added there would make key@ on a board make a key on its card at the next start, which the board run adds
# deliberately.
config_source() {
	rm -rf "$state/config"
	mkdir -p "$state/config"
	cp tests/installations/local/config/* "$state/config/"
	# A BackupPlan of the run, in place of the committed one: the backup smoke lists keys it made itself (`reseed`).
	[ ! -s "$state/backup-plan.json" ] || cp "$state/backup-plan.json" "$state/config/backup-plan.json"
	# The same for the clients: the person smoke adds one with a public key of its own.
	[ ! -s "$state/installation-client.json" ] || cp "$state/installation-client.json" "$state/config/installation-client.json"
	# The ExchangeTrust and the policy of the program key smoke, which names a cluster and a rule of its own.
	[ ! -s "$state/exchange-trust.json" ] || cp "$state/exchange-trust.json" "$state/config/exchange-trust.json"
	[ ! -s "$state/policy.cedar" ] || cp "$state/policy.cedar" "$state/config/policy.cedar"
	# And for the Boundary: the person smoke takes the console away from it for a moment.
	[ ! -s "$state/boundary.json" ] || cp "$state/boundary.json" "$state/config/boundary.json"
	# The limits of entry, which the outside smoke lowers for a moment.
	[ ! -s "$state/rate-bound.json" ] || cp "$state/rate-bound.json" "$state/config/rate-bound.json"
	# The outside variant: the Boundary of the run says that an edge stands in front of it.
	if [ "$outside" = 1 ]; then
		jq '.default.edge = "cloudflare"' "$state/config/boundary.json" >"$state/config/boundary.tmp" &&
			mv "$state/config/boundary.tmp" "$state/config/boundary.json" || return 1
	fi
	# The least generation of the KV store dev, once `least-generation` has named one.
	if [ -s "$state/least-generation" ]; then
		jq --argjson n "$(<"$state/least-generation")" '.default.least_generations = [{store: "dev", generation: $n}]' \
			tests/installations/local/config/key-plan.json >"$state/config/key-plan.json" || return 1
	fi
	if [ "$images_mode" = release ]; then
		release_catalogue "$state/config/audit-catalogue.json" || return 1
	fi
	if [ "$preset" = certificate ]; then
		go run ./tools/harness/config-seed -edit -config "$state/config" \
			-purpose '{"purpose": "x509-intermediate", "algorithm": "ES384", "slot": "9c"}' -token-certificate
	else
		go run ./tools/harness/config-seed -edit -config "$state/config" \
			-purpose '{"purpose": "token-signing-rs256", "algorithm": "RS256", "slot": "88"}'
	fi
}

# is_label and is_pair say whether an argument has the form of the label of a pair or of a public pair (1,665 bytes are 2,220
# characters of base64url).
is_label() { [[ "$1" =~ ^[a-z2-7]{52}$ ]]; }
is_pair() { [ "${#1}" -eq 2220 ] && [[ "$1" =~ ^[A-Za-z0-9_-]+$ ]]; }

# report_line prints the value of the line `NAME: value` of a report of `key check`.
report_line() { sed -n "s/^$2: //p" <<<"$1"; } # report NAME

# seed_config writes the config sources as plain documents, with the recipients of the KeyPlan when the run has learned them.
# A run keeps the pair of each node in $state/node-keys (`LABEL PAIR` lines) and the recovery pairs in $state/recovery-keys.
# The KeyPlan has the switch `remove_unlisted_wraps` once `remove-unlisted-wraps` has asked for it
# ($state/remove-unlisted-wraps). Nobody holds the private halves of the two pairs in the committed BackupPlan.
seed_config() {
	local extra=()
	if [ -s "$state/node-keys" ]; then
		# The label of a line is for this script alone; config-seed computes its own from the pair.
		awk '$1 !~ /^#/ && NF == 2 { print $2 }' "$state/node-keys" >"$state/node-keys.pub"
		extra+=(-node-keys "$state/node-keys.pub")
		[ ! -e "$state/remove-unlisted-wraps" ] || extra+=(-remove-unlisted-wraps)
	fi
	[ ! -s "$state/recovery-keys" ] || extra+=(-recovery-keys "$state/recovery-keys")
	[ ! -s "$state/slot-map" ] || extra+=(-slot-map "$state/slot-map")
	config_source || return 1
	go run ./tools/harness/config-seed -config "$state/config" -bootstrap tests/installations/local/bootstrap.yaml \
		-out "$seed/config" -bootstrap-out "$seed/bootstrap.yaml" -subjects "$state/subjects" "${extra[@]}" || return 1
	# The declaration is no document of a kind: key@ reads the file itself (docs/reference/signed-config.md, "Declarations").
	[ ! -s "$state/declaration.yaml" ] || cp "$state/declaration.yaml" "$seed/config/key-revocation-declaration.jws"
}

# read_subjects reads the sub of each test user that the policy binds from the identity provider's realm, through its
# admin API, as the bootstrap administrator of the secrets file. The policy binds by sub, never by user name
# (REQ-SUBJ-044), and the realm makes the value when it imports its users, so it is read at every prepare.
read_subjects() {
	go run ./tools/harness/upstream-subjects -config tests/installations/local/config -secrets "$secrets" -out "$state/subjects" ||
		{ echo "local: the subjects of the test users could not be read from the identity provider's realm" >&2; exit 1; }
}

# prepare makes the state of the run: the harness CA and the forwarder's leaf, the plain config documents and the bootstrap
# file, and the credentials. It prints no secret.
prepare() {
	need_env
	mkdir -p "$seed/config" "$seed/ca" "$seed/credentials/store"
	go run ./tools/harness/ca -dir "$state/ca" -host "$host,$audit_host,$console_host"
	cp "$state/ca/ca.pem" "$state/ca/leaf.pem" "$state/ca/leaf.key" "$seed/ca/"
	read_subjects
	seed_config
	# The credentials of the items of the config documents, under the names the source derives (ADR 0066: `<segment>--<id>` of
	# the secret kind): the upstream's client secret from the harness secrets file, and a random secret for each client of the
	# installation, kept across runs in $state/client-<id>. Nothing is echoed.
	(
		set +x
		umask 077
		set -a
		# shellcheck disable=SC1090
		. "$secrets"
		set +a
		[ -n "${SLUIS_LOCAL_CLIENT_SECRET:-}" ] || { echo "local: the secrets file has no SLUIS_LOCAL_CLIENT_SECRET" >&2; exit 1; }
		printf '%s' "$SLUIS_LOCAL_CLIENT_SECRET" >"$seed/credentials/store/upstream-secret--workforce"
		for c in dev example-app oidf-confidential oidf-confidential-2 oidf-logout; do
			[ -s "$state/client-$c" ] || head -c 32 /dev/urandom | base64 -w0 | tr '+/' '-_' | tr -d '=' >"$state/client-$c"
			cp "$state/client-$c" "$seed/credentials/store/installation-client-secret--$c"
		done
		# A made-up parent key of R2 for the target of the local configuration (ADR 0107): it opens nothing anywhere.
		[ -s "$state/minter-parent" ] || printf '{"access_key_id":"%s","secret_access_key":"%s"}' \
			"$(head -c 16 /dev/urandom | od -An -tx1 | tr -d ' \n')" "$(head -c 32 /dev/urandom | od -An -tx1 | tr -d ' \n')" >"$state/minter-parent"
		cp "$state/minter-parent" "$seed/credentials/store/minter-secret--example-cache"
	)
	chmod -R go-rwx "$state/ca" "$seed/credentials"
	chmod 0644 "$seed/ca/ca.pem" "$seed/ca/leaf.pem"
}

# pages builds the pages of the console (console/) from the locked packages into dist/local/console, which the console's front serves
# (SLUIS_CONSOLE_BUNDLE names another directory, and then nothing is built). The front reads them once, at its start, so it is made
# again when they changed.
pages() {
	[ -z "${SLUIS_CONSOLE_BUNDLE:-}" ] || return 0
	(cd console && yarn install --immutable >/dev/null && yarn build "$root/dist/local/console.new" >/dev/null) || { echo "local: the pages of the console did not build; run 'just console-build'" >&2; exit 1; }
	# The front runs as another user.
	chmod -R u=rwX,go=rX dist/local/console.new
	if diff -r dist/local/console.new dist/local/console >/dev/null 2>&1; then
		rm -rf dist/local/console.new
		return 0
	fi
	"${compose[@]}" rm --stop --force entry-console >/dev/null 2>&1 || true
	rm -rf dist/local/console
	mv dist/local/console.new dist/local/console
}

images() {
	if [ "$images_mode" = release ]; then
		[ -n "${SLUIS_LOCAL_VERSION:-}${SLUIS_RELEASE_IMAGES:-}" ] || { echo "local: SLUIS_LOCAL_IMAGES=release needs SLUIS_LOCAL_VERSION or SLUIS_RELEASE_IMAGES" >&2; exit 1; }
		retry "${compose[@]}" pull --quiet || { echo "local: the images of the release could not be pulled" >&2; exit 1; }
		return 0
	fi
	deploy/local/build.sh
	mkdir -p dist/local/rqlite
	case "$(uname -m)" in x86_64 | amd64) a=amd64 ;; *) a=arm64 ;; esac
	[ -x ".cache/rqlite/linux-$a/rqlited" ] || { echo "local: no rqlited; run 'just rqlite-fetch'" >&2; exit 1; }
	install -m 0755 ".cache/rqlite/linux-$a/rqlited" dist/local/rqlite/rqlited
	# What `build` and `up` would download: the base image of the build and the images that are not built here.
	local theirs
	theirs=$("${compose[@]}" config --images | grep -v '^sluis-local/' | sort -u)
	# shellcheck disable=SC2046,SC2086 # one image on each word
	retry_pull $(sed -n 's/^FROM \([^ ]*\).*/\1/p' deploy/local/Dockerfile) $theirs || { echo "local: an image could not be pulled" >&2; exit 1; }
	"${compose[@]}" build
}

# health lists the services of the project that have no health check, which are the three entries and the indexer.
cmd_up() {
	# The preset is the run's: a second `up` with another preset would sign another KeyPlan over the same volumes.
	if [ -s "$state/preset" ] && [ "$(<"$state/preset")" != "${preset:-core}" ]; then
		echo "local: this run was started as '$(<"$state/preset")' and SLUIS_LOCAL_PRESET says '${preset:-core}'; run 'just local-down' first" >&2
		exit 1
	fi
	# So is the outside variant: the Boundary and the services of a run do not change under it.
	if [ -s "$state/preset" ] && [ "$(cat "$state/outside" 2>/dev/null || true)" != "$outside" ]; then
		echo "local: this run was started with SLUIS_LOCAL_OUTSIDE '$(cat "$state/outside" 2>/dev/null || true)' and it is '$outside' now; run 'just local-down' first" >&2
		exit 1
	fi
	mkdir -p "$state"
	[ "$outside" != 1 ] || printf '1\n' >"$state/outside"
	# The form comes first: a run with a preset and no form is an older one (older_run).
	printf 'pair\n' >"$state/key-form"
	printf '%s\n' "${preset:-core}" >"$state/preset"
	prepare
	pages
	images
	if [ ! -s "$state/node-keys" ]; then
		"${compose[@]}" up -d --wait --wait-timeout 180 key || { echo "local: key@ and what it needs did not become healthy; see 'just local-logs key store'" >&2; exit 1; }
		list_recipients
	fi
	"${compose[@]}" up -d --wait --wait-timeout 180 || { echo "local: the project did not become healthy; see 'just local-status' and 'just local-logs'" >&2; cmd_status || true; exit 1; }
	publish_vkey
	if [ "$preset" = certificate ]; then
		cmd_handoff
		# ca makes the token certificate once the intermediate is installed, signer puts its chain in the ring, and exporter@
		# publishes the key set: a few passes of three loops, each a few seconds. The key set must show the chain.
		cmd_keyset_check 180
	fi
	cmd_status
}

# need_preset stops a recipe of the token certificate on a run that was not started with the preset `certificate`.
need_preset() {
	[ "$(cat "$state/preset" 2>/dev/null || true)" = certificate ] && return 0
	echo "$1: the token certificate is off in this run (the core); start it with SLUIS_LOCAL_PRESET=certificate just local-up" >&2
	exit 1
}

# key_check runs key@'s check command inside its container, with the flags the container serves with, and prints its
# report: its public pair and the label, whether the KeyPlan lists it, and how many recipients it lists. The exit
# status is the check's. Its arguments (--wraps) go before the flags of the container: the list of these ends with an empty
# line, and a command reads no flag after an empty argument. $key_service is the key@ that is asked: that of node-1, or key-N.
key_service=key
key_check() {
	local id args
	id=$("${compose[@]}" ps -q "$key_service")
	[ -n "$id" ] || { echo "local: $key_service is not running" >&2; return 1; }
	mapfile -t args < <(docker inspect --format '{{range .Config.Cmd}}{{println .}}{{end}}' "$id")
	"${compose[@]}" exec -T "$key_service" "$exec_key" check "$@" "${args[@]:1}"
}

# publish_seed puts the seeded documents into the config volume again; store@ sees them and reloads. So it does for each node of
# `add-node` that is not cut off.
publish_seed() {
	local f n
	chmod 0644 "$seed"/config/*.jws
	"${compose[@]}" run --rm --no-deps init >/dev/null
	for f in "$state"/node-*.yaml; do
		[ -s "$f" ] || continue
		n=${f##*/node-}
		n=${n%.yaml}
		[ -e "$state/cut-off-$n" ] || "${compose[@]}" run --rm --no-deps "init-$n" >/dev/null
	done
}

# publish_config seeds the config and puts it into the config volume: every document at once.
publish_config() {
	seed_config >/dev/null
	publish_seed
}

# wait_listed waits until key@ reports its pair as listed by the KeyPlan.
wait_listed() {
	local report n
	for n in $(seq 1 60); do
		report=$(key_check 2>/dev/null || true)
		if [ "$(report_line "$report" "pair listed")" = true ]; then
			echo "local: the KeyPlan lists key@'s pair"
			return 0
		fi
		sleep 1
	done
	echo "local: key@ does not see its pair in the KeyPlan after 60 s; see 'just local-logs store key'" >&2
	exit 1
}

# list_recipients is the second phase of `up`: it reads the public pair of key@, lists it in the KeyPlan, and waits until
# key@ reports it as listed. It does not list it again when the run already does.
list_recipients() {
	local report="" label="" public="" n
	if [ ! -s "$state/node-keys" ]; then
		# The serving key@ makes its pair when it starts.
		for n in $(seq 1 30); do
			report=$(key_check 2>/dev/null || true)
			label=$(report_line "$report" "pair label")
			[ -z "$label" ] || break
			sleep 1
		done
		public=$(report_line "$report" "pair public key")
		if ! is_label "$label" || ! is_pair "$public"; then
			echo "local: key@'s check gave no pair; see 'just local-logs key'. The images must be of a release that has pairs" >&2
			exit 1
		fi
		printf '# the pair of key@ on this run (key check): LABEL PAIR\n%s %s\n' "$label" "$public" >"$state/node-keys"
		publish_config
	fi
	wait_listed
}

# publish_vkey gives the indexer the verifier key of the audit log. The writer logs the public half of its log key when it
# starts, and the indexer verifies every checkpoint with it (actors/indexer/src/config.rs); the key is public, so the
# environment of one run of init carries it into the indexer's volume. The indexer reads the file at its next round.
publish_vkey() {
	local vk="" n
	for n in $(seq 1 30); do
		vk=$("${compose[@]}" logs --no-color writer 2>&1 | grep -o '"verifier_key":"[^"]*"' | tail -1 | cut -d'"' -f4 || true)
		[ -z "$vk" ] || break
		sleep 1
	done
	[ -n "$vk" ] || { echo "local: the writer's log has no verifier key; the indexer cannot follow the log" >&2; exit 1; }
	"${compose[@]}" run --rm --no-deps -e SLUIS_AUDIT_VERIFIER_KEY="$vk" init >/dev/null
}

# handoff_cli runs the sluis command-line tool as root against key@'s admin socket, in a container of its own: the key
# container's image (any image of the project would do; this one is the one key@ runs from), no network, a read-only
# root file system, no capability but the one root needs to open a socket that key@'s user owns with mode 0600. The
# socket is served to root only (the peer's uid is checked by key@), and the container sees nothing of the root's key:
# the requests and the answers are directories of the run, and the trust files are public.
handoff_cli() {
	local cli=${SLUIS_LOCAL_CLI:-dist/local/bin/cli/sluis} id image project=${COMPOSE_PROJECT_NAME:-sluis-local}
	case "$cli" in /*) ;; *) cli=$root/$cli ;; esac
	[ -x "$cli" ] || { echo "local: the hand-off needs the sluis command-line tool: $cli is missing (the build makes it; a run from published images takes it from the release archive: SLUIS_LOCAL_CLI)" >&2; return 1; }
	id=$("${compose[@]}" ps -q key)
	[ -n "$id" ] || { echo "local: key@ is not running" >&2; return 1; }
	image=$(docker inspect --format '{{.Image}}' "$id")
	docker run --rm --network none --read-only --cap-drop ALL --cap-add DAC_OVERRIDE --security-opt no-new-privileges:true \
		--user 0:0 -v "${project}_run-key:/run/sluis/key:ro" -v "$cli:/sluis-cli:ro" \
		-v "$root/$handoff_dir/requests:/requests" -v "$root/$handoff_dir/answers:/answers:ro" -v "$root/$root_dir/trust:/trust:ro" \
		--entrypoint /sluis-cli "$image" "$@"
}

# handoff is steps 4 to 6 of docs/runtimes/local.md, "The hand-off": request, certify, install. It makes the throwaway root
# when the run has none, asks key@ for the request only when the run has none (a request is audited, and a second one for
# the same stem is refused), has the root certify a request that has no answer, and installs the answer. The output of the
# install says "installed" the first time and "already-installed" after.
cmd_handoff() {
	need_preset handoff
	local pin out
	need_env_quiet
	mkdir -p "$handoff_dir/requests" "$handoff_dir/answers"
	# The key of the request lives in key@'s state volume. A volume made again with this state kept (a `docker volume rm`, or a
	# `docker compose down -v` without `local-down`) holds another key, and the answer in the state is for the old one: `key
	# install` would refuse it as key-mismatch. The creation time of the volume tells, so it is said here and not after an install.
	local vol_now vol_then
	vol_now=$(docker volume inspect --format '{{.CreatedAt}}' "${COMPOSE_PROJECT_NAME:-sluis-local}_state-key" 2>/dev/null) || vol_now=""
	if [ -s "$handoff_dir/key-volume" ]; then
		vol_then=$(<"$handoff_dir/key-volume")
		[ "$vol_then" = "$vol_now" ] || { echo "local: the volumes of this run were made again, and the hand-off in $handoff_dir was made for the old key (key install would refuse it as key-mismatch); run 'just local-down' and start again" >&2; return 1; }
	fi
	go run ./tools/harness/certifier init -dir "$root_dir" || return 1
	pin=$(<"$root_dir/trust/root.pin")
	if [ ! -s "$handoff_dir/requests/$handoff_stem.csr.pem" ]; then
		handoff_cli key request --boundary dev --dns-zone dev.local.test --out /requests --stem "$handoff_stem" ||
			{ echo "local: sluis key request failed; see 'just local-logs key'" >&2; return 1; }
		printf '%s' "$vol_now" >"$handoff_dir/key-volume"
	fi
	go run ./tools/harness/certifier certify -dir "$root_dir" -requests "$handoff_dir/requests" -answers "$handoff_dir/answers" || return 1
	out=$(handoff_cli key install /answers --boundary dev --requests /requests --ca-bundle /trust/ca-bundle.pem \
		--root-list /trust/root-list.json --root-pin "$pin") ||
		{ printf '%s\n' "$out" >&2; echo "local: sluis key install failed. see 'just local-logs key'" >&2; return 1; }
	printf '%s\n' "$out"
	HANDOFF_OUT=$out
}

# handoff_check is the idempotency smoke: a second hand-off changes nothing. The certificate is the same bytes, the request is
# the same bytes, and the install says it is already installed (a certificate that had to be installed again would say
# "installed"). It does not run key@'s request again, which would be audited.
cmd_handoff_check() {
	local cert=$handoff_dir/answers/$handoff_stem.cert.pem csr=$handoff_dir/requests/$handoff_stem.csr.pem before_cert before_csr
	need_preset handoff-check
	[ -s "$cert" ] && [ -s "$csr" ] || { echo "handoff-check: no hand-off in this run; run 'just local-up' first" >&2; exit 1; }
	before_cert=$(sha256sum "$cert") before_csr=$(sha256sum "$csr")
	cmd_handoff >/dev/null || exit 1
	[ "$before_cert" = "$(sha256sum "$cert")" ] || { echo "handoff-check: FAILED: the certificate was issued again" >&2; exit 1; }
	[ "$before_csr" = "$(sha256sum "$csr")" ] || { echo "handoff-check: FAILED: the request was made again" >&2; exit 1; }
	case "$HANDOFF_OUT" in
	*"$handoff_stem: already-installed"*) ;;
	*) echo "handoff-check: FAILED: the second install did not say already-installed: $HANDOFF_OUT" >&2; exit 1 ;;
	esac
	# The audit log agrees: key@ audited one install of this purpose, whatever the number of starts, and the record is the
	# real one (the purpose and the trust sequence of the answer). The indexer follows the log a few seconds behind.
	local recs="" n
	for n in $(seq 1 30); do
		# Only the install of the intermediate: ca has key@ keep the token certificate with a fact of the same action (purpose
		# token-signing), which is not a hand-off. The record is canonical JSON, so event_code comes before the purpose.
		recs=$(SLUIS_LOCAL_PORT=${SLUIS_LOCAL_PORT:-8443} go run ./tools/harness/audit-search -ca "$state/ca/ca.pem" -json 'action:key.certificate.install' 2>/dev/null | grep -c '"event_code":"key.certificate.install".*"purpose":"x509-intermediate"' || true)
		[ "${recs:-0}" -ge 1 ] && break
		sleep 2
	done
	[ "${recs:-0}" = 1 ] || { echo "handoff-check: FAILED: the audit log has ${recs:-0} records of key.certificate.install for the intermediate, want 1" >&2; exit 1; }
	echo "handoff-check: the hand-off of $handoff_stem is in place, a second run changed nothing, and the audit log holds one install"
}

# keyset_check is REQ-PKI-034 on the running installation: every key of the published key set carries an x5c chain of the token
# certificate, the intermediate and the root, and it verifies to the root of the hand-off (its pin is in trust/root.pin). The
# argument is how many seconds to keep trying; ca, signer and exporter@ need a moment after the install.
cmd_keyset_check() {
	need_preset keyset-check
	need_env_quiet
	[ -s "$root_dir/trust/root.pin" ] || { echo "keyset-check: no hand-off in this run; run 'just local-up' first" >&2; exit 1; }
	SLUIS_LOCAL_PORT=${SLUIS_LOCAL_PORT:-8443} go run ./tools/harness/keyset-check -ca "$state/ca/ca.pem" -pin "$(<"$root_dir/trust/root.pin")" -wait "${1:-0}s" ||
		{ echo "keyset-check: the key set has no usable x5c chain. see 'just local-logs ca signer exporter key'" >&2; exit 1; }
}

cmd_status() {
	need_env_quiet
	"${compose[@]}" ps --all --format '{{.Service}}\t{{.ID}}\t{{.State}}\t{{.Health}}' | sort | while IFS=$'\t' read -r svc id state health; do
		uid=$(docker inspect --format '{{.Config.User}}' "$id" | cut -d: -f1)
		# entry has no check command; the forwarder's probe goes through it.
		[ -n "$health" ] || { { [ "$svc" = entry ] || [ "$svc" = entry-audit ] || [ "$svc" = entry-console ]; } && health="(no check; probed through the forwarder)"; }
		[ -n "$health" ] || { [ "$svc" = indexer ] && health="(no check; it waits for the log's verifier key)"; }
		printf '%-28s uid %-6s %-9s %s\n' "$svc" "${uid:-root}" "$state" "${health:--}"
	done
}

# status reads the project only; it needs no secret, but compose wants the variable its file names.
need_env_quiet() { : "${SLUIS_UPSTREAM_TARGET:=unset:0}"; export SLUIS_UPSTREAM_TARGET; }

cmd_logs() {
	need_env_quiet
	"${compose[@]}" logs --no-color --tail 200 "$@"
}

cmd_down() {
	need_env_quiet
	"${compose[@]}" down --volumes --remove-orphans
	# The volumes held the keys of the run; so does the state below .cache/local. Both go.
	rm -rf "$state"
}

# reseed writes the config documents of a run that is up again, from the sources and the run's own copies of them (the
# recipients of the KeyPlan, a BackupPlan in $state), and puts them into the config volume; store@ sees them and reloads.
cmd_reseed() {
	[ -d "$seed/config" ] || { echo "reseed: no run; start it with 'just local-up'" >&2; exit 1; }
	publish_config
}

# tamper is the smoke step of store@'s reading of a document: with one document replaced by a signed one (a JWS, which no
# configuration is: the source is trusted for its delivery path, and a document of it is plain), a cold start of store@
# refuses it as not plain, and with the document back it starts again. The document is changed in the volume, as the root of
# the host would.
cmd_tamper() {
	need_env_quiet
	local vol=${COMPOSE_PROJECT_NAME:-sluis-local}_config doc=key-plan.jws image
	image=$(grep -m1 -o 'alpine@sha256:[0-9a-f]*' deploy/local/compose.yaml)
	"${compose[@]}" stop store >/dev/null
	docker run --rm -v "$vol:/c" --entrypoint sh "$image" -c \
		"cp /c/$doc /tmp/orig && printf '{\"payload\": \"e30\", \"signatures\": []}' >/c/$doc && ! cmp -s /c/$doc /tmp/orig"
	# A new container, so that its log holds this start and no earlier one.
	"${compose[@]}" up -d --no-deps --force-recreate store >/dev/null 2>&1
	local refused="" state=""
	for _ in $(seq 1 30); do
		if "${compose[@]}" logs --no-color store 2>&1 | grep -q 'not a plain document'; then refused=yes; break; fi
		sleep 1
	done
	state=$("${compose[@]}" ps --format '{{.State}} {{.Health}}' store)
	# The document back: init copies the documents of the seed into the volume again.
	"${compose[@]}" run --rm --no-deps init >/dev/null 2>&1
	"${compose[@]}" up -d --no-deps --force-recreate --wait --wait-timeout 90 store >/dev/null 2>&1 || { echo "tamper: FAILED: store@ did not start with the document restored" >&2; exit 1; }
	case "$state" in *healthy*) [ "$state" != "running healthy" ] || refused="" ;; esac
	if [ "$refused" = yes ]; then
		echo "tamper: store@ refused the signed document as not plain (it was '$state'), and started again with the document restored"
	else
		echo "tamper: FAILED: no refusal was logged, or store@ ran healthy with a changed document (state '$state')" >&2
		exit 1
	fi
}

# own_project refuses a Compose project that is not this checkout's: every container of it must have been made from
# deploy/local of this checkout, and there must be one. A restore deletes data, so it never acts on a project by its name
# alone.
own_project() {
	local project=${COMPOSE_PROJECT_NAME:-sluis-local} dirs
	dirs=$(docker ps --all --filter "label=com.docker.compose.project=$project" --format '{{.Label "com.docker.compose.project.working_dir"}}' | sort -u)
	[ -n "$dirs" ] || { echo "local: the project $project has no container; start it with 'just local-up'. Nothing was touched" >&2; exit 1; }
	[ "$dirs" = "$root/deploy/local" ] || { echo "local: the containers of the project $project were not made by this checkout; nothing was touched" >&2; exit 1; }
	[ -d "$seed/config" ] || { echo "local: there is no state of a run in $state; nothing was touched" >&2; exit 1; }
}

# restore_env is what a command of a restore that starts containers needs: the run's own upstream, which a recreated
# sidecar would otherwise lose.
restore_env() {
	[ -n "${SLUIS_UPSTREAM_TARGET:-}" ] || { echo "local: SLUIS_UPSTREAM_TARGET is not set; give the value that 'local-up' had" >&2; exit 1; }
}

# volume_sh runs a shell command as a uid over one volume of the project, mounted at /d. The volume must exist: `docker
# run` would make an empty one for a name it does not know.
volume_sh() { # volume uid command
	local volume=${COMPOSE_PROJECT_NAME:-sluis-local}_$1 image
	docker volume inspect "$volume" >/dev/null || { echo "local: there is no volume $volume" >&2; return 1; }
	image=$(grep -m1 -o 'alpine@sha256:[0-9a-f]*' deploy/local/compose.yaml)
	docker run --rm --network none --read-only --cap-drop ALL --user "$2:$2" -v "$volume:/d" --entrypoint sh "$image" -c "$3"
}

cmd_restore_window() {
	own_project
	restore_env
	# Every service stops: a write of any actor would make the target not empty.
	"${compose[@]}" stop >/dev/null
	# The engine holds the durable and the temp store and nothing else. exporter@'s job state is of the deleted store.
	volume_sh rqlite-data 60999 'find /d -mindepth 1 -delete'
	volume_sh state-exporter 61013 'find /d -name job-state.json -delete'
	"${compose[@]}" up -d --wait --wait-timeout 120 rqlite drv-store-file drv-store-credential drv-writer-spool
	# The durable driver serves Restore for the time of the window only: its command as generated, and the flag.
	local command
	command=$("${compose[@]}" config --format json | jq -c '.services["drv-store-rqlite-durable"].command + ["--allow-restore"]')
	printf 'services:\n  drv-store-rqlite-durable:\n    command: %s\n' "$command" >"$state/restore-window.yaml"
	"${compose[@]}" -f "$state/restore-window.yaml" up -d --no-deps --force-recreate --wait --wait-timeout 120 drv-store-rqlite-durable
	"${compose[@]}" up -d --no-deps --force-recreate --wait --wait-timeout 120 drv-store-rqlite-temp
	echo "local: the restore window is open: the durable and temp stores are empty, and only the drivers and the audit transport run"
}

# restore runs `store restore plan|apply` as store@ (its uid, its sockets), once, in a container of its own.
cmd_restore() { # phase from key sha384 [flag...]
	local phase=${1:-} from=${2:-} key=${3:-} sha=${4:-}
	case "$phase" in plan | apply) ;; *) echo "usage: local.sh restore plan|apply FROM KEY SHA384 [FLAG...]" >&2; exit 2 ;; esac
	[ -d "$from" ] && [ -f "$key" ] || { echo "local: FROM must be a folder and KEY a file" >&2; exit 2; }
	shift 4 || { echo "usage: local.sh restore plan|apply FROM KEY SHA384 [FLAG...]" >&2; exit 2; }
	own_project
	restore_env
	"${compose[@]}" run --rm --no-deps -T -v "$(realpath "$from"):/restore/from:ro" -v "$(realpath "$key"):/restore/key:ro" \
		store restore "$phase" --boundary dev --bootstrap /etc/sluis/bootstrap.d/dev.yaml --from /restore/from \
		--identity /restore/key --expect-sha384 "$sha" "$@"
}

cmd_restore_maker() { # label
	is_label "${1:-}" || { echo "usage: local.sh restore-maker LABEL" >&2; exit 2; }
	own_project
	volume_sh state-key 61014 "umask 077 && printf '%s\n' $1 >/d/restore-maker"
}

cmd_restore_end() {
	own_project
	restore_env
	rm -f "$state/restore-window.yaml"
	"${compose[@]}" up -d --no-deps --force-recreate --wait --wait-timeout 120 drv-store-rqlite-durable
	"${compose[@]}" up -d --wait --wait-timeout 180 || { echo "local: the project did not become healthy after the restore; see 'just local-status' and 'just local-logs'" >&2; cmd_status || true; exit 1; }
}

cmd_logout_window() { # ca.pem
	local ca=${1:-}
	[ -f "$ca" ] || { echo "usage: local.sh logout-window CA_PEM: a file of certificates" >&2; exit 2; }
	own_project
	need_env_quiet
	# The address and the certificate of a delivery are checked as everywhere (kits/go/egress): only the network and the roots differ.
	printf 'services:\n  session:\n    network_mode: !reset null\n    environment:\n      SSL_CERT_FILE: /logout-ca.pem\n    volumes:\n      - type: bind\n        source: %s\n        target: /logout-ca.pem\n        read_only: true\n' \
		"$(jq -n --arg path "$(realpath "$ca")" '$path')" >"$state/logout-window.yaml"
	"${compose[@]}" -f "$state/logout-window.yaml" up -d --no-deps --wait --wait-timeout 120 session ||
		{ echo "local: session@ did not become healthy with a network; 'deploy/local/local.sh logout-window-end' puts it back" >&2; exit 1; }
}

cmd_logout_window_end() {
	own_project
	need_env_quiet
	"${compose[@]}" up -d --no-deps --wait --wait-timeout 120 session || { echo "local: session@ did not become healthy without its network; see 'just local-logs session'" >&2; exit 1; }
	rm -f "$state/logout-window.yaml"
}

cmd_lose_node() {
	own_project
	need_env_quiet
	"${compose[@]}" down --volumes --remove-orphans
	rm -f "$state/restore-window.yaml"
}

cmd_new_node() {
	restore_env
	[ -d "$seed/config" ] || { echo "local: there is no config of a run in $state" >&2; exit 1; }
	local project=${COMPOSE_PROJECT_NAME:-sluis-local} left
	left=$(docker ps --all --quiet --filter "label=com.docker.compose.project=$project"; docker volume ls --quiet --filter "label=com.docker.compose.project=$project")
	[ -z "$left" ] || { echo "local: the project $project still has containers or volumes: lose the node first ('local.sh lose-node')" >&2; exit 1; }
	seed_config >/dev/null
	chmod 0644 "$seed"/config/*.jws
	"${compose[@]}" run --rm --no-deps init >/dev/null
	"${compose[@]}" up -d --wait --wait-timeout 120 drv-key-software drv-writer-spool
	# key@ once, with store@ stopped: it makes its keys, cannot write its certificate and ends.
	local status=0
	timeout 60 "${compose[@]}" run --rm --no-deps -T key 2>&1 || status=$?
	echo "local: key@ started once and ended with status $status"
	local args
	mapfile -t args < <("${compose[@]}" config --format json | jq -r '.services.key.command[1:][]')
	status=0
	"${compose[@]}" run --rm --no-deps -T key check "${args[@]}" 2>&1 || status=$?
	echo "local: key check ended with status $status"
}

cmd_list_recipient() { # label pair [lost-label]
	local line label=${1:-} public=${2:-} lost=${3:-}
	{ is_label "$label" && is_pair "$public" && { [ -z "$lost" ] || is_label "$lost"; }; } ||
		{ echo "usage: local.sh list-recipient LABEL PAIR [LOST_LABEL]" >&2; exit 2; }
	own_project
	{
		while IFS= read -r line; do
			case "$line" in
			"$label "*) ;;
			*) [ -n "$lost" ] && [ "${line%% *}" = "$lost" ] || printf '%s\n' "$line" ;;
			esac
		done <"$state/node-keys"
		printf '%s %s\n' "$label" "$public"
	} >"$state/node-keys.new"
	mv "$state/node-keys.new" "$state/node-keys"
	publish_config
}

cmd_list_recovery_key() { # pair [gone-pair]
	local line pair=${1:-} gone=${2:-}
	{ is_pair "$pair" && { [ -z "$gone" ] || is_pair "$gone"; }; } ||
		{ echo "usage: local.sh list-recovery-key PAIR [GONE_PAIR]" >&2; exit 2; }
	own_project
	if [ -n "$gone" ] && ! grep -qxF -- "$gone" "$state/recovery-keys" 2>/dev/null; then
		echo "local: the KeyPlan of this run does not list the recovery pair to take out; nothing was changed" >&2
		exit 1
	fi
	{
		if [ -s "$state/recovery-keys" ]; then
			while IFS= read -r line; do
				[ -n "$gone" ] && [ "$line" = "$gone" ] || printf '%s\n' "$line"
			done <"$state/recovery-keys"
		fi
		printf '%s\n' "$pair"
	} >"$state/recovery-keys.new"
	mv "$state/recovery-keys.new" "$state/recovery-keys"
	publish_config
}

# cmd_remove_unlisted_wraps publishes the KeyPlan with `remove_unlisted_wraps` and waits until key@ has deleted every wrap for
# a pair that the plan does not list (docs/operations/pairs.md). It asks for that only where no data key lacks a wrap; every
# refusal is before anything is written.
cmd_remove_unlisted_wraps() {
	[ $# -eq 0 ] || { echo "usage: local.sh remove-unlisted-wraps" >&2; exit 2; }
	own_project
	restore_env
	[ -s "$state/node-keys" ] || { echo "local: the KeyPlan of this run lists no node; nothing was changed" >&2; exit 1; }
	local report left keys cannot n
	# The check fails while a data key lacks a wrap or key@'s pair is not listed; the lines say it once more.
	if ! report=$(key_check --wraps 2>/dev/null) || [ "$(report_line "$report" "pair listed")" != true ] ||
		[ "$(report_line "$report" "data keys without a wrap for a listed recipient")" != 0 ]; then
		echo "local: 'local.sh key-check --wraps' does not say that every data key has a wrap for every listed recipient; nothing was changed" >&2
		exit 1
	fi
	left=$(report_line "$report" "wraps for or by unlisted pairs")
	[ -n "$left" ] || { echo "local: key@'s check does not count the wraps for or by unlisted pairs: these images cannot remove them. Nothing was changed" >&2; exit 1; }
	echo "local: $left wraps are for or by pairs that the KeyPlan does not list"
	: >"$state/remove-unlisted-wraps"
	if ! seed_config >/dev/null; then
		rm -f "$state/remove-unlisted-wraps"
		echo "local: the KeyPlan could not be made; nothing was published" >&2
		exit 1
	fi
	publish_seed
	# key@ removes them in its walk, which begins when it reads the plan and opens at most two wraps a second.
	for n in $(seq 1 100); do
		report=$(key_check --wraps 2>/dev/null || true)
		if [ "$(report_line "$report" "unlisted wraps are removed")" = true ]; then
			left=$(report_line "$report" "wraps for or by unlisted pairs")
			keys=$(report_line "$report" "data keys with a wrap for or by an unlisted pair")
			cannot=$(report_line "$report" "data keys with an unlisted wrap that this node cannot compare")
			if [ "$left" = 0 ]; then
				echo "local: no wrap is left for or by an unlisted pair"
				return 0
			fi
			if [ -n "$keys" ] && [ "$keys" = "$cannot" ]; then
				echo "local: $left wraps stay: this node has no wrap of its own for $cannot data keys, so it cannot compare them and removes none (docs/operations/pairs.md)" >&2
				exit 1
			fi
		fi
		sleep 3
	done
	echo "local: after 5 minutes ${left:-some} wraps for or by unlisted pairs are left; see 'just local-logs key' and key.refuse with op rewrap in the audit log" >&2
	exit 1
}

# node_services are the services that a node of `add-node` has of its own, in the order of their start, without its init.
node_services=(drv-key-software drv-store-file drv-store-credential drv-store-rqlite-durable drv-store-rqlite-temp store key signer)

# need_node stops a command on a node that `add-node` did not make.
need_node() { # N
	{ [[ "${1:-}" =~ ^[2-9]$ ]] && [ -s "$state/node-$1.yaml" ]; } || { echo "local: name a node that add-node made, by its number" >&2; exit 2; }
	own_project
}

# cmd_add_node starts a node beside node-1. Its services are those of the generated Compose file under other names, with volumes of
# their own; the engine, policy and the audit transport are node-1's.
cmd_add_node() { # N
	local n=${1:-} report label public i ready=""
	[[ "$n" =~ ^[2-9]$ ]] || { echo "usage: local.sh add-node N: a number from 2 to 9" >&2; exit 2; }
	own_project
	restore_env
	[ ! -e "$state/node-$n.yaml" ] || { echo "local: the node $n is there already" >&2; exit 1; }
	# One rqlite, one spool of the audit transport: these two volumes are shared.
	"${one_node[@]}" config --format json | jq --arg n "$n" '
		(["init"] + $ARGS.positional) as $own | ["audit"] as $shared |
		def volume: if IN($shared[]) then . else . + "-" + $n end;
		def service: if IN($own[]) then . + "-" + $n else . end;
		def named: map(if . == "node-1" then "node-" + $n else . end);
		(.services | with_entries(select(.key | IN($own[])))) as $s |
		[$s | to_entries[] | select(.key != "init") | .value.volumes[]? | select(.type == "volume") | .source] as $used |
		{
			services: ($s | with_entries(
				.key |= service
				| .value |= (del(.build) | .pull_policy = "never"
					| .command |= named
					| if .healthcheck.test then .healthcheck.test |= named else . end
					| .volumes |= map(if .type == "volume" then .source |= volume else . end)
					| if .depends_on then .depends_on |= with_entries(.key |= service) else . end))),
			volumes: ([$used[] | select(IN($shared[]) | not) | {(volume): {}}] | add)
		}
		# The init of the node makes the volumes of the node alone.
		| (.volumes | keys) as $made
		| .services["init-" + $n].volumes |= map(select(.type != "volume" or (.source | IN($made[]))))
	' --args "${node_services[@]}" >"$state/node-$n.yaml.new"
	mv "$state/node-$n.yaml.new" "$state/node-$n.yaml"
	compose+=(-f "$state/node-$n.yaml")
	"${compose[@]}" run --rm --no-deps "init-$n" >/dev/null
	key_service=key-$n
	"${compose[@]}" up -d --no-recreate --wait --wait-timeout 180 "$key_service" || { echo "local: key@ of the node $n did not become healthy" >&2; exit 1; }
	for i in $(seq 1 30); do
		report=$(key_check 2>/dev/null || true)
		label=$(report_line "$report" "pair label")
		public=$(report_line "$report" "pair public key")
		if is_label "$label" && is_pair "$public"; then ready=yes; break; fi
		sleep 1
	done
	[ "$ready" = yes ] || { echo "local: key@ of the node $n gave no pair" >&2; exit 1; }
	printf '%s %s\n' "$label" "$public" >>"$state/node-keys"
	printf '%s' "$label" >"$state/node-$n.label"
	# The slot map lists every node or none: signing keys that it does not list are not taken once it lists one.
	if [ ! -s "$state/slot-map" ]; then
		key_service=key
		report_line "$(key_check)" "slot map" >"$state/slot-map"
	fi
	report_line "$report" "slot map" >>"$state/slot-map"
	publish_config
	key_service=key-$n
	wait_listed
	key_service=key
	wait_listed
	"${compose[@]}" up -d --no-recreate --wait --wait-timeout 180 "signer-$n" || { echo "local: signer of the node $n did not become healthy" >&2; exit 1; }
}

# node_containers prints the ids of the containers of a node, in the order of their start.
node_containers() { # N
	local s
	for s in "${node_services[@]}"; do "${compose[@]}" ps --all --quiet "$s-$1"; done
}

cmd_stop_node() { # N
	need_node "${1:-}"
	need_env_quiet
	local ids
	mapfile -t ids < <(node_containers "$1")
	docker stop "${ids[@]}" >/dev/null
}

# cmd_start_node starts the containers as they were, with their volumes. It does not wait: the services of a node that was withdrawn
# may never be healthy.
cmd_start_node() { # N
	need_node "${1:-}"
	need_env_quiet
	local ids
	mapfile -t ids < <(node_containers "$1")
	docker start "${ids[@]}" >/dev/null
}

cmd_cut_off_node() { # N
	need_node "${1:-}"
	: >"$state/cut-off-$1"
}

cmd_drop_node() { # N
	need_node "${1:-}"
	restore_env
	local label
	label=$(<"$state/node-$1.label")
	grep -v "^$label " "$state/node-keys" >"$state/node-keys.new"
	jq -c --arg node "node-$1" 'select(.node != $node)' "$state/slot-map" >"$state/slot-map.new"
	mv "$state/node-keys.new" "$state/node-keys"
	mv "$state/slot-map.new" "$state/slot-map"
	: >"$state/remove-unlisted-wraps"
	publish_config
}

cmd_least_generation() { # N
	[[ "${1:-}" =~ ^[1-9][0-9]{0,9}$ ]] || { echo "usage: local.sh least-generation N" >&2; exit 2; }
	own_project
	restore_env
	printf '%s' "$1" >"$state/least-generation"
	publish_config
}

cmd_declaration() { # FILE
	[ -s "${1:-}" ] || { echo "usage: local.sh declaration FILE" >&2; exit 2; }
	own_project
	restore_env
	cp "$1" "$state/declaration.yaml"
	publish_config
}

case "${1:-}" in
up) cmd_up ;;
down) cmd_down ;;
status) cmd_status ;;
logs) shift; cmd_logs "$@" ;;
tamper) cmd_tamper ;;
handoff) cmd_handoff ;;
handoff-check) cmd_handoff_check ;;
keyset-check) cmd_keyset_check 0 ;;
reseed) cmd_reseed ;;
owns) own_project ;;
restore-window) cmd_restore_window ;;
restore) shift; cmd_restore "$@" ;;
restore-maker) shift; cmd_restore_maker "$@" ;;
restore-end) cmd_restore_end ;;
key-check)
	shift
	if [ "${1:-}" = --node ]; then
		need_node "${2:-}"
		key_service=key-$2
		shift 2
	fi
	[ $# -eq 0 ] || [ "$*" = --wraps ] || { echo "usage: local.sh key-check [--node N] [--wraps]" >&2; exit 2; }
	own_project
	need_env_quiet
	key_check "$@"
	;;
remove-unlisted-wraps) shift; cmd_remove_unlisted_wraps "$@" ;;
lose-node) cmd_lose_node ;;
new-node) cmd_new_node ;;
list-recipient) shift; cmd_list_recipient "$@" ;;
list-recovery-key) shift; cmd_list_recovery_key "$@" ;;
vkey) own_project; need_env_quiet; publish_vkey ;;
add-node) shift; cmd_add_node "$@" ;;
stop-node) shift; cmd_stop_node "$@" ;;
start-node) shift; cmd_start_node "$@" ;;
cut-off-node) shift; cmd_cut_off_node "$@" ;;
drop-node) shift; cmd_drop_node "$@" ;;
least-generation) shift; cmd_least_generation "$@" ;;
declaration) shift; cmd_declaration "$@" ;;
logout-window) shift; cmd_logout_window "$@" ;;
logout-window-end) cmd_logout_window_end ;;
*) echo "usage: local.sh up | down | status | logs [service...] | reseed | tamper | handoff | handoff-check | keyset-check | owns | restore-window | restore plan|apply FROM KEY SHA384 [FLAG...] | restore-maker LABEL | restore-end | key-check [--node N] [--wraps] | lose-node | new-node | list-recipient LABEL PAIR [LOST_LABEL] | list-recovery-key PAIR [GONE_PAIR] | remove-unlisted-wraps | vkey | add-node N | stop-node N | start-node N | cut-off-node N | drop-node N | least-generation N | declaration FILE | logout-window CA_PEM | logout-window-end" >&2; exit 2 ;;
esac

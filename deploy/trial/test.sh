#!/usr/bin/env bash
# The test of the trial (docs/runtimes/trial.md): unpack the release file, `up` with no toolchain on the PATH, sign alice in
# with a real browser through the console and the identity provider, `status`, `up` again, `allow`, `down` and `up` again with
# the same accounts, three kills of the containers and `up`, `disallow`, then `down --delete-data --images` with the folder
# state gone, and see that nothing is left and that only the images that the trial downloaded went. Before the start: an
# Engine that is too old or not to be read is refused, and so is a second run while one holds the lock. A taken port stops
# `up` before it makes, downloads or starts anything, at the first start and after a `down`.
#
#   deploy/trial/test.sh ARCHIVE
#
# `sluis-trial` runs with `env -i` and PATH=/usr/bin:/bin. With SLUIS_TRIAL_TEST_IMAGE=<image> it runs instead in a container
# of that image, with the Docker socket, which shows what a computer needs: the image must hold sh, the base tools, openssl
# and docker with its Compose plugin. The browser is the test's own and runs outside, as a person's does (it needs node, the
# packages of console/ and a Chromium, as `just local-console-smoke`). The settings of `sluis-trial` (SLUIS_TRIAL_PORT and
# the others) are passed on.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
archive=$(cd "$(dirname "${1:?usage: test.sh ARCHIVE}")" && pwd)/$(basename "$1")
project=${SLUIS_TRIAL_NAME:-sluis-trial-test}
port=${SLUIS_TRIAL_PORT:-19443}
idp_port=${SLUIS_TRIAL_IDP_PORT:-19180}
work=$(mktemp -d)
tar -xzf "$archive" -C "$work"
dir=$(echo "$work"/sluis-trial_*)

settings=("SLUIS_TRIAL_NAME=$project" "SLUIS_TRIAL_PORT=$port" "SLUIS_TRIAL_IDP_PORT=$idp_port" "SLUIS_TRIAL_SUBNET=${SLUIS_TRIAL_SUBNET:-}")
trial() {
	if [ -n "${SLUIS_TRIAL_TEST_IMAGE:-}" ]; then
		local e=()
		for s in "${settings[@]}"; do e+=(-e "$s"); done
		docker run --rm --network host --user "$(id -u):$(id -g)" --group-add "$(stat -c %g /var/run/docker.sock)" \
			-v /var/run/docker.sock:/var/run/docker.sock -v "$work:$work" -e HOME=/tmp "${e[@]}" \
			"$SLUIS_TRIAL_TEST_IMAGE" sh "$dir/sluis-trial" "$@"
	else
		env -i PATH=/usr/bin:/bin HOME="$work" "${settings[@]}" "$dir/sluis-trial" "$@"
	fi
}
leftovers() {
	local f="label=com.docker.compose.project=$project"
	docker ps --all --filter "$f" --format 'container {{.Names}}'
	docker volume ls --filter "$f" --format 'volume {{.Name}}'
	docker network ls --filter "$f" --format 'network {{.Name}}'
}
fail() {
	echo "trial-test: FAILED: $*" >&2
	exit 1
}
[ -z "$(leftovers)" ] || fail "a project named $project is there already; nothing was touched"
# The images of the release, by digest, and which of them this computer holds before the trial.
mapfile -t images < <(sed -n 's/^\(.*\):[^:@]*@\(sha256:[0-9a-f]*\)$/\1@\2/p' "$dir/release-images.txt")
present() { local i; for i in "${images[@]}"; do ! docker image inspect "$i" >/dev/null 2>&1 || echo "$i"; done; }
pulled_here=
cleanup() {
	local rc=$?
	if [ -d "$dir/state" ] || [ -n "$(leftovers)" ]; then
		[ "$rc" -eq 0 ] || trial logs >&2 || true
		trial down --delete-data >/dev/null || true
	fi
	[ -z "$pulled_here" ] || docker image rm "$pulled_here" >/dev/null 2>&1 || true
	rm -rf "$work"
}
trap cleanup EXIT

# An Engine older than 28, or one whose version cannot be read, is refused before anything is made. A stand-in for docker
# answers; with a new enough version the script goes on and stops at the project that the stand-in says another folder made.
mkdir "$work/fake"
cat >"$work/fake/docker" <<'EOF'
#!/bin/sh
case "$*" in
"compose version --short") echo 2.40.0 ;;
"version --format"*) [ -n "$FAKE_ENGINE" ] || exit 1; echo "$FAKE_ENGINE" ;;
"ps "*) echo /another/folder ;;
esac
EOF
chmod +x "$work/fake/docker"
engine() { env -i PATH="$work/fake:/usr/bin:/bin" HOME="$work" FAKE_ENGINE="$1" "${settings[@]}" "$dir/sluis-trial" up 2>&1; }
for case_ in '27.5.1|too old' '20.10.24+dfsg1|too old' '|cannot read' 'dev|cannot read' '28.0.0-rc.1|was not made by this folder' '29.1.3-0ubuntu1|was not made by this folder'; do
	if out=$(engine "${case_%|*}"); then fail "up went on with Engine '${case_%|*}'"; fi
	grep -q "${case_#*|}" <<<"$out" || fail "Engine '${case_%|*}': $out"
done
[ ! -e "$dir/state" ] || fail "a refused up made the folder state"

# A second run waits its turn; a lock that a killed run left behind does not stay.
if [ -z "${SLUIS_TRIAL_TEST_IMAGE:-}" ]; then
	# (its command line names sluis-trial, as that of a run does)
	bash -c 'while :; do sleep 1; done' sluis-trial-holder &
	holder=$!
	sleep 1
	mkdir "$dir/.lock"
	echo "$holder" >"$dir/.lock/pid"
	if out=$(trial down 2>&1); then fail "down ran while another run held the lock"; fi
	grep -q 'is changing this trial' <<<"$out" || fail "the lock's message: $out"
	[ "$(cat "$dir/.lock/pid")" = "$holder" ] || fail "a refused run touched the lock"
	kill "$holder"
	wait "$holder" 2>/dev/null || true
	trial down >/dev/null || fail "a lock left behind blocked"
	[ ! -e "$dir/.lock" ] || fail "the lock stayed"
fi

# One image of the release is on the computer before `up`: `down --images` must leave it.
if ! docker image inspect "${images[0]}" >/dev/null 2>&1; then
	# A download that fails is tried again (tools/ci/retry.sh).
	"$root/tools/ci/retry.sh" docker pull --quiet "${images[0]}" >/dev/null
	pulled_here=${images[0]}
fi
before_images=$(present)

# hold PORT: a program of the test listens on it, until `let_go`.
hold() {
	node -e 'require("node:net").createServer().listen(Number(process.argv[1]), "127.0.0.1", () => console.log("held"))' "$1" >"$work/holder.log" &
	holder=$!
	for _ in $(seq 1 100); do
		! grep -q held "$work/holder.log" || return 0
		sleep 0.1
	done
	fail "the test could not listen on port $1"
}
let_go() {
	kill "$holder"
	wait "$holder" 2>/dev/null || true
}
# refused_for PORT VARIABLE: `up` stops, names the port and how to choose another.
refused_for() {
	hold "$1"
	if out=$(trial up 2>&1); then fail "up went on with port $1 taken"; fi
	let_go
	grep -q "holds port $1 .*$2=[0-9]* ./sluis-trial up" <<<"$out" || fail "port $1 taken: $out"
	[ -z "$(docker ps --all -q --filter "label=com.docker.compose.project=$project")" ] || fail "up with a taken port left containers"
	[ "$before_images" = "$(present)" ] || fail "up with a taken port downloaded images"
}
refused_for "$port" SLUIS_TRIAL_PORT
refused_for "$idp_port" SLUIS_TRIAL_IDP_PORT
[ ! -e "$dir/state" ] || fail "up with a taken port made the folder state"

start=$SECONDS
trial up | tee "$work/first.log"
echo "trial-test: up took $((SECONDS - start)) s"
# A long start says how far it is.
grep -q '^waiting: [0-9]* of [0-9]* parts are ready$' "$work/first.log" || fail "up was silent while it waited"
# Nothing that only the tests use is in the archive, or in what `up` seeded from it (pack.sh takes it out).
only_tests='oidf|emobix|u-[0-9]{4}|example-db|example-behind|example-agent|example-keys|k8s:local|aws:local|spare-operator|acme/app|globex|photos|home\.local|db\.example|behind\.example|app\.local\.test'
if (cd "$dir" && grep -rnE "$only_tests" . --exclude-dir=console --exclude-dir=ca --exclude=audit-catalogue.json | cut -c1-200 >&2); then
	fail "the trial holds something that only the tests use"
fi
for f in program-keys program-trust backup-plan; do
	[ "$(cat "$dir/config/$f.json")" = '{}' ] || fail "$f.json of the trial is not empty"
done
(cd "$root/console" && node test/real/trial.ts "$dir")
trial status
# The audit indexer starts after it has the log's key: no error of its configuration, and it indexes.
service() { docker ps -aq --filter "label=com.docker.compose.project=$project" --filter "label=com.docker.compose.service=$1"; }
indexer=$(service indexer)
# The whole log is read (no `grep -q`): with pipefail, a grep that ends at its first match makes `docker logs` fail.
if docker logs "$indexer" 2>&1 | grep 'indexer\.config' >/dev/null; then fail "the indexer started without its configuration"; fi
for _ in $(seq 1 60); do
	docker logs "$indexer" 2>&1 | grep 'indexed to a verified checkpoint' >/dev/null && break
	sleep 2
done
docker logs "$indexer" 2>&1 | grep 'indexed to a verified checkpoint' >/dev/null || fail "the audit log was not indexed"
secrets=$(cat "$dir/state/password-alice" "$dir/state/upstream-secret" "$dir/state/ca.pem" | sha256sum)
trial up >"$work/second.log" || { cat "$work/second.log" >&2; fail "a second up failed"; }
[ "$secrets" = "$(cat "$dir/state/password-alice" "$dir/state/upstream-secret" "$dir/state/ca.pem" | sha256sum)" ] || fail "a second up made new secrets"
[ ! -e "$dir/state/ca/ca.key" ] || fail "the key of the certificate authority was kept"
[ ! -e "$dir/state/fill.sed" ] || fail "the file with the secrets for sed was kept"
if trial status | grep -E 'unhealthy|Exited|Restarting' | grep -v '^init ' >&2; then fail "a service is not running"; fi
(cd "$root/console" && node test/real/trial.ts "$dir")
# Ports are published on the loopback address and nowhere else.
published=$(docker ps --filter "label=com.docker.compose.project=$project" --format '{{.Ports}}' | tr ',' '\n' | grep -- '->' || true)
if [ -z "$published" ] || grep -qv '127\.0\.0\.1:' <<<"$published"; then fail "a port is published beyond 127.0.0.1: $published"; fi

# The realm that the trial ships names no `acr` that says multi-factor.
if grep -q 'acr:mfa' "$dir/idp/realm.json" "$dir/state/idp/realm.json"; then fail "the realm maps an acr that says multi-factor"; fi

# The health check of key@ asks for the attestation of each key every few seconds: a software key has none, which the
# driver says once, not as a warning each time.
if docker logs "$(service drv-key-software)" 2>&1 | grep '"WARN".*no_attestation' >/dev/null; then fail "the key driver warns about attestations"; fi
if [ "$(docker logs "$(service drv-key-software)" 2>&1 | grep -c '"method":"Attest"')" -gt 3 ]; then fail "the key driver logs every attestation"; fi

# The accounts of the test identity provider, with their IDs.
accounts() {
	local c
	c=$(docker ps -q --filter "label=com.docker.compose.project=$project" --filter label=com.docker.compose.service=keycloak)
	docker exec "$c" /opt/keycloak/bin/kcadm.sh get users -r sluis-test --fields id,username --format csv --noquotes \
		--no-config --server http://127.0.0.1:8080 --realm master --user admin --password "$(cat "$dir/state/idp-admin-password")" 2>/dev/null | sort
}
before=$(accounts)
[ -n "$before" ] || fail "the accounts of the identity provider could not be read"

# `allow` gives bob, who was refused, the console.
trial allow "$(cat "$dir/state/sub-bob")"
(cd "$root/console" && node test/real/trial.ts "$dir" bob-allowed)

# A plain `down` keeps the data; `up` starts the same trial, with the same accounts and the right that `allow` gave.
trial down >"$work/down.log" || { cat "$work/down.log" >&2; fail "down failed"; }
[ -z "$(docker ps --all -q --filter "label=com.docker.compose.project=$project")" ] || fail "down left containers"
[ -e "$dir/state/settings" ] || fail "a plain down removed the folder state"
before_images_all=$before_images
before_images=$(present)
refused_for "$idp_port" SLUIS_TRIAL_IDP_PORT
before_images=$before_images_all
trial up >"$work/third.log" || { cat "$work/third.log" >&2; fail "up after down failed"; }
[ "$before" = "$(accounts)" ] || fail "up after down changed the accounts"
[ "$secrets" = "$(cat "$dir/state/password-alice" "$dir/state/upstream-secret" "$dir/state/ca.pem" | sha256sum)" ] || fail "up after down made new secrets"
(cd "$root/console" && node test/real/trial.ts "$dir" bob-allowed)

# `status` says it when a part does not run.
docker stop "$(service writer)" >/dev/null
said=$(trial status)
grep -q 'NOT RUNNING or not healthy: .*writer' <<<"$said" || fail "status does not say that the writer is down: $said"
trial up >"$work/writer.log" || { cat "$work/writer.log" >&2; fail "up with a stopped writer failed"; }

# The containers killed under it and, as after a restart of the computer, started again by Docker in no order: `up` brings
# the trial back each time. First only the parts that need the others (they wait, or end and are started again), then all at
# once, then none.
running() { docker ps -q --filter "label=com.docker.compose.project=$project"; }
for round in some all none; do
	running | xargs docker kill >/dev/null
	case "$round" in
	some) for s in writer indexer keycloak idp-loopback; do docker start "$(service "$s")" >/dev/null || true; done ;;
	all) docker ps -aq --filter "label=com.docker.compose.project=$project" --filter status=exited |
		while read -r c; do
			[ "$(docker inspect --format '{{.HostConfig.RestartPolicy.Name}}' "$c")" = no ] || echo "$c"
		# One by one, in the order Docker lists them: one that joins the network of another that is not up yet fails here.
		done | while read -r c; do docker start "$c" >/dev/null || true; done ;;
	esac
	sleep 30
	start=$SECONDS
	trial up >"$work/kill-$round.log" || { cat "$work/kill-$round.log" >&2; fail "up after a kill ($round started) failed"; }
	echo "trial-test: up after a kill ($round started) took $((SECONDS - start)) s"
	if trial status | grep -E 'unhealthy|Restarting' >&2; then fail "a service is not well after a kill ($round started)"; fi
done
[ "$before" = "$(accounts)" ] || fail "a kill changed the accounts"
(cd "$root/console" && node test/real/trial.ts "$dir" bob-allowed)

# `disallow` takes it back: bob is refused again, and a second `disallow` has nothing to take.
bob=$(cat "$dir/state/sub-bob")
trial disallow "$bob"
(cd "$root/console" && node test/real/trial.ts "$dir")
if trial disallow "$bob" >/dev/null 2>&1; then fail "disallow of an account without a right passed"; fi

# Another folder of the same trial, with the same name of the project, removes nothing.
held=$(leftovers | sort)
mkdir "$work/other"
tar -xzf "$archive" -C "$work/other"
env -i PATH=/usr/bin:/bin HOME="$work" "${settings[@]}" "$work"/other/sluis-trial_*/sluis-trial down --delete-data >/dev/null
[ "$held" = "$(leftovers | sort)" ] || fail "a folder that made nothing removed something"

# The folder state gone without a `down`: the labels show what this folder made.
rm -rf "$dir/state"
said=$(trial down)
grep -q 'down --delete-data' <<<"$said" || fail "down does not say how to remove what is left: $said"
[ "$held" = "$(leftovers | sort)" ] || fail "a plain down without the folder state removed something"
trial down --delete-data --images
[ -z "$(leftovers)" ] || fail "down --delete-data left: $(leftovers)"
[ ! -e "$dir/state" ] || fail "down --delete-data left the folder state"
[ "$before_images" = "$(present)" ] || fail "down --images did not leave exactly the images that were there before: $(present)"
echo "trial-test: passed"

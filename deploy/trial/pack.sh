#!/usr/bin/env bash
# Make the release file of the trial, sluis-trial_<version>.tar.gz (docs/runtimes/trial.md), from the files of the local
# installation of this tree and the files of one release. It keeps no second copy of the configuration: every file in the
# archive is a file of the tree, or one with the few changes below, each of which fails when its source has changed shape.
#
#   deploy/trial/pack.sh DIST [OUT]
#
# DIST is a release directory: metadata.json (the version), release-images.txt, audit-catalogue.json and the archive of the
# console, whose pages the trial serves. The archive is written to OUT (default: DIST). The same input gives the same bytes.
#
# The changes: the names `*.local.test` become `*.localhost` (a browser resolves them to this computer), the issuer and the
# console carry the port, the KeyPlan gets the RS256 purpose that `local-up` adds too, the realm's users get ids, and the
# values of a run are left as placeholders that `sluis-trial up` fills.
set -euo pipefail

root=$(cd "$(dirname "$0")/../.." && pwd)
dist=$(cd "${1:?usage: pack.sh DIST [OUT]}" && pwd)
out=$(cd "${2:-$dist}" && pwd)
die() {
	echo "trial-pack: $*" >&2
	exit 1
}

version=$(sed -n 's/.*"version"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' "$dist/metadata.json" | head -1)
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || die "no version in $dist/metadata.json"
for f in release-images.txt audit-catalogue.json; do
	[ -s "$dist/$f" ] || die "$dist/$f is missing"
done
grep -q "\"release\"[[:space:]]*:[[:space:]]*\"$version\"" "$dist/audit-catalogue.json" || die "the audit catalogue is not of version $version"
if grep -v ":$version@sha256:[0-9a-f]\{64\}$" "$dist/release-images.txt" | grep -q .; then
	die "release-images.txt names an image that is not of version $version, or has no digest"
fi

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
top=$work/sluis-trial_$version
local_=$root/tests/installations/local
mkdir -p "$top/deploy/local" "$top/deploy/trial" "$top/config" "$top/idp" "$top/console" "$top/tests/installations/local"

# change FILE SED-EXPRESSION...: each expression must change the file, or the source has drifted.
change() {
	local f=$1 e
	shift
	for e in "$@"; do
		cp "$f" "$work/before"
		sed -i -e "$e" "$f"
		if cmp -s "$work/before" "$f"; then die "${f#"$top"/}: the change '$e' found nothing"; fi
	done
}

# The files of the local installation, as they are.
cp "$root/deploy/local/compose.yaml" "$root/deploy/local/compose.release.yaml" "$root/deploy/local/init.sh" "$top/deploy/local/"
# compose.yaml names the folder of exporter@'s destinations by its place in the tree.
cp -R "$local_/exporter" "$top/tests/installations/local/exporter"
cp "$local_/bootstrap.yaml" "$top/bootstrap.yaml"
cp "$local_"/config/* "$top/config/"
cp "$dist/audit-catalogue.json" "$top/config/audit-catalogue.json"
cp "$dist/release-images.txt" "$top/release-images.txt"

# After a restart of the computer the whole trial comes back by itself, not only the parts that had failed when Docker stopped.
change "$top/deploy/local/compose.yaml" 's/^    restart: "on-failure"$/    restart: unless-stopped/'

# The names. rp_id is the one value that cannot be the top name: a browser takes no passkey for `localhost` as a whole on a
# name below it.
change "$top/config/front-host.json" 's/"rp_id": "local\.test"/"rp_id": "dev.localhost"/'
sed -i -e 's/local\.test/localhost/g' "$top"/config/*
change "$top/config/boundary.json" 's|"issuer": "https://sluis\.dev\.localhost"|"issuer": "https://sluis.dev.localhost:__PORT__"|'
change "$top/config/front-host.json" 's|"https://sluis\.dev\.localhost"|"https://sluis.dev.localhost:__PORT__"|'
change "$top/config/installation-client.json" 's|"https://sluis-console\.dev\.localhost/callback"|"https://sluis-console.dev.localhost:__PORT__/callback"|'
change "$top/config/upstream.json" 's|http://127\.0\.0\.1:8180/|http://127.0.0.1:__IDP_PORT__/|'
grep -q 'sluis-console\.dev\.localhost/' "$top"/config/installation-client.json && die "a redirect of the console has no port"

# The tests' configuration declares clients, accounts, programs, keys and a mint target that only the tests use. The
# trial ships none of them: the clients are an allow list, and a policy or a document that changed its shape stops the packing.
# (`sessions` is what the console's list of people asks a token for, `kv` what `sluis kv` does)
jq '. as $all | ["sluis-cli", "console", "sessions", "kv", "example-app"] | map(. as $k | if $all[$k] then {($k): $all[$k]} else error($k) end) | add' \
	"$top/config/installation-client.json" >"$work/clients.json" || die "installation-client.json lacks a client that the trial keeps"
cp "$work/clients.json" "$top/config/installation-client.json"
# (no plan, not a plan with no recipient, which store@ refuses)
for f in program-keys.json program-trust.json backup-plan.json installation-minter-target.json minter-bounds.json; do
	printf '{}\n' >"$top/config/$f"
done
# The rules of policy.cedar, one to a paragraph: the ones about those accounts and clients go, and a heading that is left
# with no rule goes too.
awk -v RS= -v drop='bind-example-users bind-dev-admins bind-prod-admins bind-all-admins bind-kv-reader bind-kv-writer
	example-db-agents-to-example-behind never-hold-the-spare-operator release-signing-from-tag
	photos-keeper-never-opens-root delegate-company-bindings delegate-revocation' '
	function die(m) { print "trial-pack: policy.cedar: " m >"/dev/stderr"; failed = 1; exit 1 }
	BEGIN { split(drop, ids); for (i in ids) wanted["@id(\"" ids[i] "\")"] = 1 }
	{
		for (k in wanted) if (index($0, k)) { delete wanted[k]; next }
		if (index($0, "@id(\"exchange-confidential-for-itself\")")) {
			if (!sub(/\nunless \{[^}]*\};/, ";")) die("exchange-confidential-for-itself has no unless")
			if (!sub(/^.*@id/, "// A confidential client that exchanges a person\047s token gets a token for itself alone.\n@id")) die("no @id")
			narrowed++
		}
		if (index($0, "@id(\"example-app-fresh-mfa\")")) {
			if (!sub(/ \|\| resource == Client::"dev\/example-db"/, "")) die("example-app-fresh-mfa names no database")
			if (!sub(/ and its database want /, " wants ")) die("the comment of example-app-fresh-mfa changed")
			narrowed++
		}
		p[++n] = $0
	}
	END {
		if (failed) exit 1
		for (k in wanted) die("no rule " k)
		if (narrowed != 2) die("a rule to narrow is gone")
		for (i = 1; i <= n; i++) {
			if (p[i] ~ /^\/\/ ---- [^\n]*$/ && (i == n || p[i + 1] ~ /^\/\/ ---- /)) continue
			printf "%s\n\n", p[i]
		}
	}' "$top/config/policy.cedar" >"$work/policy.cedar"
cp "$work/policy.cedar" "$top/config/policy.cedar"

# The RS256 key, which local.sh adds to its copy too: OpenID Connect Discovery requires RS256 to be offered.
change "$top/config/key-plan.json" 's|"purposes": \[|"purposes": [\n      {"purpose": "token-signing-rs256", "algorithm": "RS256", "slot": "88"},|'
grep -q '"recipients": \[\]' "$top/config/key-plan.json" || die "key-plan.json has no empty list of recipients"

# The forwarder.
cp "$root/deploy/local/Caddyfile" "$top/Caddyfile"
change "$top/Caddyfile" '/^# Port 443 is for a client/,/^# Kubernetes API server/d' '/^https:\/\/sluis\.dev\.local\.test:443,$/d' 's/local\.test/localhost/g' 's/localhost:8443/localhost:__PORT__/g'

# The realm of the test identity provider.
cp "$local_/idp/realm.json" "$top/idp/realm.json"
change "$top/idp/realm.json" \
	's|"https://sluis\.dev\.local\.test/callback"|"https://sluis.dev.localhost:__PORT__/callback"|' \
	's/"username": "alice",/"id": "__SUB_ALICE__",\n      "username": "alice",/' \
	's/"username": "bob",/"id": "__SUB_BOB__",\n      "username": "bob",/'

# The test realm maps an `acr` that says multi-factor to every sign-in, the second factor or not: a sign-in through an outside
# provider that a person adds would carry it without one. The trial's realm names no `acr` of its own; sluis reads `amr`, which
# only the forms of the local users write. The realm of the tests stays as it is.
change "$top/idp/realm.json" '/"acr\.loa\.map":/d'
grep -q 'acr:mfa' "$top/idp/realm.json" && die "the realm still maps an acr that says multi-factor"

# The flow that a person picks for a provider they add ("Post login flow"): after the provider, a one-time code at this
# Keycloak, and only then the multi-factor mark. The console takes no sign-in without a second factor.
flow='{"alias": "sluis-after-provider", "description": "After an outside provider: a one-time code here, then the multi-factor mark", "providerId": "basic-flow", "topLevel": true, "builtIn": false, "authenticationExecutions": [{"authenticator": "auth-otp-form", "authenticatorConfig": "amr-otp", "authenticatorFlow": false, "requirement": "REQUIRED", "priority": 10, "userSetupAllowed": true}, {"authenticator": "allow-access-authenticator", "authenticatorConfig": "amr-mfa", "authenticatorFlow": false, "requirement": "REQUIRED", "priority": 20, "userSetupAllowed": false}]},'
change "$top/idp/realm.json" "s/\"authenticationFlows\": \\[\$/\"authenticationFlows\": [\\n    $flow/"

# The clients whose secret a run makes: the list of local.sh.
clients=$(sed -n 's/^[[:space:]]*for c in \(dev .*\); do$/\1/p' "$root/deploy/local/local.sh")
[ -n "$clients" ] || die "local.sh: the list of clients with a secret was not found"
# (the conformance suite's clients, `oidf-*`, are not in the trial)
# shellcheck disable=SC2086 # words
printf '%s\n' $clients | grep -v '^oidf-' | paste -sd' ' >"$top/clients"

# The trial's own files.
cp "$root/deploy/trial/compose.trial.yaml" "$root/deploy/trial/compose.idp.yaml" "$top/deploy/trial/"
image=$(sed -n 's/^image=\(quay\.io\/keycloak\/keycloak@sha256:[0-9a-f]\{64\}\).*/\1/p' "$local_/idp/start.sh")
[ -n "$image" ] || die "idp/start.sh: the pinned image of Keycloak was not found"
change "$top/deploy/trial/compose.idp.yaml" "s|^    image: __KEYCLOAK_IMAGE__|    image: $image|"
install -m 0755 "$root/deploy/trial/sluis-trial" "$top/sluis-trial"
cp "$root/deploy/trial/README.txt" "$root/LICENSE" "$top/"
printf '%s\n' "$version" >"$top/VERSION"

# The pages of the console, from the release's own archive of the console.
pages=$dist/sluis-actor-console_${version}_linux_amd64.tar.gz
[ -s "$pages" ] || die "$pages is missing"
mkdir "$work/pages"
tar -xzf "$pages" -C "$work/pages"
[ -s "$work/pages/pages/index.html" ] || die "the console's archive has no pages" # pages/ (tools/release/pkgs/pages.go)
cp -R "$work/pages/pages/." "$top/console/"

# The same bytes from the same input: fixed order, owners, times and modes.
chmod -R u=rwX,go=rX "$top"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$root" log -1 --format=%ct)}
name=sluis-trial_$version.tar.gz
tar -C "$work" --sort=name --mtime="@$epoch" --owner=0 --group=0 --numeric-owner -cf - "sluis-trial_$version" | gzip -9n >"$out/$name"
# The finished file is looked at here, so also in the release job, which packs the file that it publishes.
"$root/deploy/trial/check.sh" "$out/$name"
echo "trial-pack: $out/$name ($(wc -c <"$out/$name") bytes)"

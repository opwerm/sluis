#!/usr/bin/env bash
# Sign the repository of one preview build and hand it to the server that serves it (docs/distribution/packages.md, "Preview packages").
#
#   PREVIEW_PUBLISH=<json> tools/release/preview-publish.sh <repo-dir>
#
# <repo-dir> is the output of preview-repo.sh for one build, with the version of the build in a file VERSION. The workflow
# preview-publish.yaml runs this, and it is the only place where the preview key exists outside the secret store. So it runs nothing but
# this repository's scripts and the tools of the runner's image: bash, curl, gpg, jq, openssl and tar. In this order:
#   1. GitHub's identity token of this job buys a short login at the secret store (OpenBao), which decides whether this job may publish;
#   2. the store signs a client certificate of a few minutes for a key made here, which is what the server lets in;
#   3. a build that is served already is left alone, so a second run of the job does no harm;
#   4. the key is read, the metadata is signed (preview-sign.sh), and the key is deleted again;
#   5. the tree goes up as one tar, and the script waits until the server serves it. The server makes the switch, whole or not at all.
#
# PREVIEW_PUBLISH says where all of that is. It holds no secret:
#   openbao      the address of the store         login, role, audience   how to log in: the path, the role, and whom the token is for
#   key          the path of the key (KV v2, fields private_key and fingerprint)
#   certificate  the path that signs a certificate request, and `name`, the common name to ask for
#   upload       the address of the server        ca                      the root certificate of both addresses, PEM
#
# Secrets live in memory (/dev/shm) and in no argument, and are never printed.
set -euo pipefail
repo=${1:?usage: preview-publish.sh <repo-dir>}
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
die() { echo "preview-publish: $*" >&2; exit 1; }
version=$(cat "$repo/VERSION") || die "$repo has no file VERSION"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+-[a-z]+\.[0-9]+\.[0-9]{14}\.g[0-9a-f]{12}$ ]] || die "'$version' is not the version of a preview build"
[ -f "$repo/apt/dists/preview/Release" ] || die "$repo is not the output of preview-repo.sh"
[ -n "${ACTIONS_ID_TOKEN_REQUEST_URL:-}" ] || die "this job has no identity token: it needs the permission id-token: write"
[ "$(stat -f -c %T /dev/shm)" = tmpfs ] || die "/dev/shm is not in memory"

umask 077
work=$(mktemp -d /dev/shm/preview-publish.XXXXXX)
tar=
# shellcheck disable=SC2329 # the trap runs it
cleanup() {
    local rc=$?
    GNUPGHOME=$work/gnupg gpgconf --kill all 2>/dev/null || true
    [ ! -s "$work/login" ] || bao POST auth/token/revoke-self </dev/null >/dev/null 2>&1 || true
    rm -rf "${work:?}" ${tar:+"$tar"}
    exit "$rc"
}
trap cleanup EXIT

setting() { jq -er --arg k "$1" '.[$k] // empty' <<<"${PREVIEW_PUBLISH:-}" || die "PREVIEW_PUBLISH does not say '$1'"; }
openbao=$(setting openbao) login=$(setting login) role=$(setting role) audience=$(setting audience)
key=$(setting key) certificate=$(setting certificate) name=$(setting name) upload=$(setting upload)
setting ca >"$work/ca.pem"

http() { curl --silent --show-error --fail --max-time 60 --retry 3 --retry-connrefused "$@"; }
# bao METHOD PATH: a request to the store with the login, its body from the standard input.
bao() { http --cacert "$work/ca.pem" --request "$1" --header "@$work/login" --data @- "$openbao/v1/$2"; }
# server ARGUMENT...: a request to the server with the client certificate.
server() { curl --silent --show-error --fail --cacert "$work/ca.pem" --cert "$work/client.pem" --key "$work/client.key" "$@"; }
served() { [ "$(server --max-time 20 "$upload/builds/$version/VERSION" 2>/dev/null)" = "$version" ]; }

# 1. The login.
printf 'Authorization: Bearer %s\n' "$ACTIONS_ID_TOKEN_REQUEST_TOKEN" >"$work/github"
http --header "@$work/github" "$ACTIONS_ID_TOKEN_REQUEST_URL&audience=$audience" >"$work/identity.json" || die "GitHub gave no identity token"
: >"$work/login"
jq --arg role "$role" '{role: $role, jwt: .value}' "$work/identity.json" | bao POST "$login" >"$work/login.json" ||
    die "the secret store refused this job: only a push to main may publish"
jq -er '"X-Vault-Token: " + .auth.client_token' "$work/login.json" >"$work/login" || die "the login has no token"
rm "$work/github" "$work/identity.json" "$work/login.json"

# 2. The certificate for the server.
openssl req -new -newkey ec -pkeyopt ec_paramgen_curve:secp384r1 -nodes -subj "/CN=$name" -keyout "$work/client.key" -out "$work/client.csr" 2>/dev/null
jq -n --rawfile csr "$work/client.csr" --arg name "$name" '{csr: $csr, common_name: $name}' | bao POST "$certificate" >"$work/certificate.json" ||
    die "the secret store signed no certificate"
jq -er '.data | .certificate, .issuing_ca' "$work/certificate.json" >"$work/client.pem"

# 3. Nothing to do?
if served; then
    echo "preview-publish: $version is served already"
    exit 0
fi

# 4. The signature.
export GNUPGHOME=$work/gnupg
mkdir "$GNUPGHOME"
bao GET "$key" </dev/null >"$work/key.json" || die "the secret store gave no key"
jq -er .data.data.private_key "$work/key.json" | gpg --batch --quiet --import
fingerprint=$(jq -er .data.data.fingerprint "$work/key.json")
rm "$work/key.json"
"$root/tools/release/preview-sign.sh" "$repo" "$fingerprint"
gpgconf --kill all
rm -rf "$GNUPGHOME"

# 5. The upload.
tar=$(mktemp "${RUNNER_TEMP:-/tmp}/preview-publish.XXXXXX.tar")
tar --create --file "$tar" --directory "$repo" --owner 0 --group 0 --numeric-owner .
server --max-time 600 --upload-file "$tar" "$upload/incoming/new/$version.tar" || die "the server did not take the build"
for _ in $(seq 1 60); do
    if served; then
        echo "preview-publish: $version is served, signed by $fingerprint"
        exit 0
    fi
    sleep 3
done
die "the server took $version and does not serve it: its log says why"

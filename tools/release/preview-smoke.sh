#!/usr/bin/env bash
# Install preview packages from a signed preview repository, in containers (`just preview-smoke`).
#
#   tools/release/preview-smoke.sh <builds-dir> [debian|ubuntu|rocky|al2023]...
#
# <builds-dir> holds a directory for each build, named by its version, as preview-repo.sh reads it. The newest is the build under test,
# and it needs at least one older build to upgrade from: an earlier preview, the packages of the last release, or both. The script makes
# the repository as the one that is served is made (preview-repo.sh), signs it with a key it makes and deletes (preview-sign.sh), and
# serves it on 127.0.0.1. On each distribution, in clean containers with nothing mounted and with the signature required:
#   fresh:   the versions sort as they must by the comparison of dpkg or rpm itself (the last release, the builds, the next release), and
#            every package of the build under test installs;
#   upgrade: the packages of a host (all but the drivers) at the oldest build, then at each newer one in turn. Before the last step the
#            ordinary upgrade of the system must leave them alone: a preview is installed only when somebody asks for it.
# It tests the architecture of the machine it runs on. SLUIS_PACKAGES_TOOL is the executable of tools/release/packages, for a runner
# without Go. It needs docker, curl and gpg, and it leaves no container, process or key behind.
# shellcheck disable=SC2016 # the scripts that run in the containers are single-quoted on purpose
set -euo pipefail

builds=${1:?usage: preview-smoke.sh <builds-dir> [debian|ubuntu|rocky|al2023]...}
shift
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
declare -A image=(
    [debian]='debian:13@sha256:9c6e381421d0f48d1b8133e573f33c185ee16cbf505eda9c4a8a4791b25ea8a6'
    [ubuntu]='ubuntu:26.04@sha256:6a06111c3b0a8600feadb270aec771dc239bf407b25625f93f44ab00e11f4d3c'
    [rocky]='rockylinux/rockylinux:10@sha256:827d37bc128288ccf160ee318bb3cb92d591164cb217e92f8bc61e3982ae1834'
    [al2023]='amazonlinux:2023@sha256:3ccfbe800f864982b0a4e124a614b2382518cbd04b3c1cd35202bd46f392675b'
)
declare -A family=([debian]=deb [ubuntu]=deb [rocky]=rpm [al2023]=rpm)
platforms=("$@")
[ ${#platforms[@]} -gt 0 ] || platforms=(debian ubuntu rocky al2023)
for p in "${platforms[@]}"; do [ -n "${image[$p]:-}" ] || { echo "preview-smoke: unknown platform '$p'" >&2; exit 2; }; done
case "$(uname -m)" in x86_64) arch=amd64 ;; aarch64 | arm64) arch=arm64 ;; *) echo "preview-smoke: no packages for $(uname -m)" >&2; exit 2 ;; esac

work=$(mktemp -d)
server_pid=
names=()
cleanup() {
    local rc=$?
    for n in "${names[@]}"; do docker rm --force "$n" >/dev/null 2>&1 || true; done
    if [ -n "$server_pid" ]; then kill "$server_pid" 2>/dev/null || true; wait "$server_pid" 2>/dev/null || true; fi
    GNUPGHOME=$work/gnupg gpgconf --kill all 2>/dev/null || true
    rm -rf "${work:?}"
    exit "$rc"
}
trap cleanup EXIT

tool=${SLUIS_PACKAGES_TOOL:-}
if [ -z "$tool" ]; then
    tool=$work/packages
    go -C "$root/tools/release/packages" build -o "$tool" .
fi

# The builds in the order of their versions, as the packages write them (a tilde for the first dash).
mapfile -t found < <(find "$builds" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sed 's/-/~/' | LC_ALL=C sort -V)
[ "${#found[@]}" -gt 0 ] || { echo "preview-smoke: $builds holds no build" >&2; exit 2; }
packages_of() { find "$builds/${1/\~/-}" -name "*_$arch.deb" -printf '%f\n' | sed 's/_.*//' | LC_ALL=C sort; }
new=${found[-1]}
mapfile -t all < <(packages_of "$new")
[ "${#all[@]}" -gt 0 ] || { echo "preview-smoke: no $arch package in $new" >&2; exit 2; }
# An older build may be for the other architecture alone, as the builds of main are for arm64: a host of this one never had it.
chain=()
for v in "${found[@]}"; do
    if [ -n "$(packages_of "$v")" ]; then chain+=("$v"); else echo "preview-smoke: $v has no $arch package: the upgrade leaves it out"; fi
done
[ "${#chain[@]}" -ge 2 ] || { echo "preview-smoke: $builds holds ${#chain[@]} build(s) for $arch: there is nothing to upgrade from" >&2; exit 2; }
# The last release and the ones that can come next, from the version under test (preview-version.sh).
[[ "$new" =~ ^(([0-9]+\.[0-9]+)\.([0-9]+))~([A-Za-z]+)\.([0-9]+)\.[0-9]{14}\.g[0-9a-f]{12}$ ]] || { echo "preview-smoke: the newest build, $new, is not a preview" >&2; exit 2; }
final=${BASH_REMATCH[1]} word=${BASH_REMATCH[4]} n=${BASH_REMATCH[5]}
last=$final~$word.$n
[ "$n" != 0 ] || last=${BASH_REMATCH[2]}.$((BASH_REMATCH[3] - 1))
mapfile -t order < <(printf '%s\n' "$last" "${chain[@]}" | LC_ALL=C sort -Vu)
order+=("$final~$word.$((n + 1))" "$final")
echo "preview-smoke: the build under test is $new ($arch, ${#all[@]} packages); the upgrade goes through: ${chain[*]}"

export GNUPGHOME=$work/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-generate-key 'sluis preview smoke (throwaway) <noreply@example.org>' ed25519 sign 1d 2>"$work/gpg.log" || { cat "$work/gpg.log" >&2; exit 1; }
key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
SLUIS_PACKAGES_TOOL=$tool "$root/tools/release/preview-repo.sh" "$builds" "$work/repo"
"$root/tools/release/preview-sign.sh" "$work/repo" "$key"

"$tool" serve -dir "$work/repo" -addr 127.0.0.1:0 >"$work/server.log" 2>&1 &
server_pid=$!
url=
for _ in $(seq 1 50); do
    url=$(sed -n 's|^serving .* on \(http://127\.0\.0\.1:[0-9]*\)$|\1|p' "$work/server.log" | head -1)
    [ -z "$url" ] || break
    sleep 0.2
done
[ -n "$url" ] || { echo "preview-smoke: the server did not start:" >&2; cat "$work/server.log" >&2; exit 1; }

# What runs in a container. The scripts read SMOKE_URL, SMOKE_KEY (the public key), SMOKE_SCENARIO, SMOKE_ORDER (versions, ascending),
# SMOKE_CHAIN (the builds, ascending) and SMOKE_ALL (the packages of the newest build).
common='
set -euo pipefail
ok() { echo "ok   $*"; }
die() { echo "FAIL $*" >&2; exit 1; }
quiet() { "$@" >/tmp/log 2>&1 || { cat /tmp/log >&2; die "$*"; }; }
host="sluis-cli sluis sluis-store sluis-key sluis-exporter sluis-identity"
new=${SMOKE_CHAIN##* }
at() { # at VERSION PACKAGE...: each package is installed at that version, and the command-line tool says it
    local v=$1 p; shift
    for p in "$@"; do [ "$(ver "$p")" = "$v" ] || die "$p is $(ver "$p"), want $v"; done
    [[ "$(sluis version | sed -n 1p)" == "sluis ${v/\~/-} "* ]] || die "sluis version says $(sluis version | sed -n 1p), want ${v/\~/-}"
}
in_order() {
    local a= b
    for b in $SMOKE_ORDER; do [ -z "$a" ] || below "$a" "$b" || die "$a does not sort below $b"; a=$b; done
    ok "sorted by $1: ${SMOKE_ORDER// / < }"
}
'
deb_script="$common"'
export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/apt/keyrings
printf "%s\n" "$SMOKE_KEY" >/etc/apt/keyrings/sluis-preview.asc
echo "deb [signed-by=/etc/apt/keyrings/sluis-preview.asc] $SMOKE_URL/apt preview main" >/etc/apt/sources.list.d/sluis-preview.list
quiet apt-get update
apt-cache policy sluis | grep -F "$SMOKE_URL/apt" >/dev/null || { cat /tmp/log >&2; die "apt does not offer sluis from the signed repository"; }
ver() { dpkg-query -W -f="\${Version}" "$1"; }
below() { dpkg --compare-versions "$1" lt "$2"; }
if [ "$SMOKE_SCENARIO" = fresh ]; then
    in_order "dpkg --compare-versions"
    quiet apt-get install -y $SMOKE_ALL
    at "$new" $SMOKE_ALL
    ok "every package installs at $new: $SMOKE_ALL"
else
    for v in ${SMOKE_CHAIN% *}; do
        quiet apt-get install -y $(printf "%s=$v " $host)
        at "$v" $host
        ok "at $v"
    done
    apt-get --simulate upgrade >/tmp/log
    ! grep "^Inst sluis" /tmp/log || die "an ordinary upgrade would move to a preview"
    ok "an ordinary upgrade stays at $v"
    quiet apt-get install -y -t preview $host
    at "$new" $host
    ok "upgraded to $new when asked"
fi
[ -z "$(dpkg --audit)" ] || die "$(dpkg --audit)"
'
rpm_script="$common"'
printf "%s\n" "$SMOKE_KEY" >/etc/pki/rpm-gpg/sluis-preview.asc
cat >/etc/yum.repos.d/sluis-preview.repo <<REPO
[sluis-preview]
name=sluis preview builds
baseurl=$SMOKE_URL/dnf/\$basearch
enabled=0
repo_gpgcheck=1
gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/sluis-preview.asc
REPO
ver() { rpm -q --qf "%{version}" "$1"; }
below() { [ "$(rpm --eval "%{lua: print(rpm.vercmp(\"$1\", \"$2\"))}")" = -1 ]; }
if [ "$SMOKE_SCENARIO" = fresh ]; then
    in_order "rpm.vercmp"
    quiet dnf -y --enablerepo=sluis-preview install $SMOKE_ALL
    at "$new" $SMOKE_ALL
    ok "every package installs at $new: $SMOKE_ALL"
else
    for v in ${SMOKE_CHAIN% *}; do
        quiet dnf -y --enablerepo=sluis-preview install $(printf "%s-$v " $host)
        at "$v" $host
        ok "at $v"
    done
    quiet dnf -y upgrade "sluis*"
    at "$v" $host
    ok "an ordinary upgrade stays at $v"
    quiet dnf -y --enablerepo=sluis-preview upgrade "sluis*"
    at "$new" $host
    ok "upgraded to $new when asked"
fi
'

run() { # run PLATFORM SCENARIO: one fresh container with the script on its standard input, on the host network to reach the loopback server
    local script=$rpm_script
    [ "${family[$1]}" = rpm ] || script=$deb_script
    timeout 900 docker run --rm --interactive --name "preview-pkg-$$-$1-$2" --network host -e "SMOKE_URL=$url" -e "SMOKE_KEY=$(cat "$work/repo/keys/sluis-preview.asc")" \
        -e "SMOKE_SCENARIO=$2" -e "SMOKE_ORDER=${order[*]}" -e "SMOKE_CHAIN=${chain[*]}" -e "SMOKE_ALL=${all[*]}" "${image[$1]}" bash -s <<<"$script"
}
pids=()
labels=()
for p in "${platforms[@]}"; do
    for s in fresh upgrade; do
        names+=("preview-pkg-$$-$p-$s")
        run "$p" "$s" >"$work/$p-$s.log" 2>&1 &
        pids+=($!)
        labels+=("$p-$s")
    done
done
fail=0
for i in "${!pids[@]}"; do
    if wait "${pids[$i]}"; then r=passed; else r=FAILED; fail=1; fi
    echo "preview-smoke: ${labels[$i]}: $r"
    sed "s/^/  /" "$work/${labels[$i]}.log"
done
[ "$fail" -eq 0 ] || { echo "preview-smoke: FAILED" >&2; exit 1; }
echo "preview-smoke: passed on: ${platforms[*]}"

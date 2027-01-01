#!/usr/bin/env bash
# Install preview packages from a signed preview repository, in containers (`just preview-smoke`).
#
#   tools/release/preview-smoke.sh <builds-dir> <version> [debian|ubuntu|rocky|al2023]...
#
# <builds-dir> holds a directory for each build, named by its version, as preview-repo.sh reads it. <version> is the build under test
# (preview-version.sh), and it needs at least one older build to upgrade from: an earlier preview, the packages of the last release, or
# both. A build above it is left out. The script makes the repository as the one that is served is made (preview-repo.sh), signs it
# with a key it makes and deletes (preview-sign.sh), and serves it on 127.0.0.1. On each distribution, in clean containers with nothing
# mounted and with the signature required:
#   fresh:   the versions sort as they must by the comparison of dpkg or rpm itself (the last release, the builds, the next release), and
#            every package of the build under test installs;
#   upgrade: the packages of a host (all but the drivers) at the oldest build, then at each newer one in turn. Before the last step the
#            ordinary upgrade of the system must leave them alone: a preview is installed only when somebody asks for it.
# One release is of the numbering before this line (ADR 0087): 2.0.0-alpha.1, which sorts above every 0.x build. It is served from a
# repository of its own, because each published build is one and a host never sees both. A host starts from it, the ordinary upgrade
# must leave it alone, and it moves to this line by a downgrade that is allowed by name.
# It tests the architecture of the machine it runs on. SLUIS_PACKAGES_TOOL is the executable of tools/release/packages, for a runner
# without Go. It needs docker, curl and gpg, and it leaves no container, process or key behind.
# shellcheck disable=SC2016 # the scripts that run in the containers are single-quoted on purpose
set -euo pipefail

usage='usage: preview-smoke.sh <builds-dir> <version> [debian|ubuntu|rocky|al2023]...'
builds=${1:?$usage}
version=${2:?$usage}
shift 2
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

# The builds in the order of their versions, as the packages write them (a tilde for the first dash).
mapfile -t found < <(find "$builds" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' | sed 's/-/~/' | LC_ALL=C sort -V)
[ "${#found[@]}" -gt 0 ] || { echo "preview-smoke: $builds holds no build" >&2; exit 2; }
packages_of() { find "$builds/${1/\~/-}" -name "*_$arch.deb" -printf '%f\n' | sed 's/_.*//' | LC_ALL=C sort; }
new=${version/-/\~}
[ -d "$builds/$version" ] || { echo "preview-smoke: $builds holds no build $version, the build under test" >&2; exit 2; }
mapfile -t all < <(packages_of "$new")
[ "${#all[@]}" -gt 0 ] || { echo "preview-smoke: no $arch package in $new" >&2; exit 2; }
# The last release of the numbering before this line (ADR 0087).
before_0087=2.0.0~alpha.1
old=
chain=()
for v in "${found[@]}"; do
    # An older build may be for the other architecture alone, as the builds of main are for arm64: a host of this one never had it.
    if [ -z "$(packages_of "$v")" ]; then
        echo "preview-smoke: $v has no $arch package: the upgrade leaves it out"
    elif [ "$v" = "$before_0087" ] && [[ "$new" == 0.* ]]; then
        old=$v
    elif [ "$v" != "$new" ] && [ "$(printf '%s\n%s\n' "$v" "$new" | LC_ALL=C sort -V | tail -1)" = "$v" ]; then
        echo "preview-smoke: $v is not older than the build under test: the upgrade leaves it out"
    else
        chain+=("$v")
    fi
done
steps=${#chain[@]}
[ -z "$old" ] || steps=$((steps + 1))
[ "$steps" -ge 2 ] || { echo "preview-smoke: $builds holds ${#chain[@]} build(s) for $arch up to $new: there is nothing to upgrade from" >&2; exit 2; }
# The last release and the ones that can come next, from the version under test (preview-version.sh).
[[ "$new" =~ ^(([0-9]+\.[0-9]+)\.([0-9]+))~([A-Za-z]+)\.([0-9]+)\.[0-9]{14}\.g[0-9a-f]{12}$ ]] || { echo "preview-smoke: the build under test, $new, is not a preview" >&2; exit 2; }
final=${BASH_REMATCH[1]} word=${BASH_REMATCH[4]} n=${BASH_REMATCH[5]}
last=$final~$word.$n
if [ "$n" = 0 ]; then
    # A build after a stable release, or one from before the first release of the line (x.y.0 alpha.0), which has no last release.
    last=
    [ "${BASH_REMATCH[3]}" = 0 ] || last=${BASH_REMATCH[2]}.$((BASH_REMATCH[3] - 1))
fi
# The versions of this line alone: the one before it sorts above them all, which the containers check by itself.
mapfile -t order < <(printf '%s\n' ${last:+"$last"} "${chain[@]}" | LC_ALL=C sort -Vu)
order+=("$final~$word.$((n + 1))" "$final")
echo "preview-smoke: the build under test is $new ($arch, ${#all[@]} packages); the upgrade goes through: ${old:+$old (by a downgrade) }${chain[*]}"

tool=${SLUIS_PACKAGES_TOOL:-}
if [ -z "$tool" ]; then
    tool=$work/packages
    go -C "$root/tools/release/packages" build -o "$tool" .
fi

export GNUPGHOME=$work/gnupg
mkdir -m 0700 "$GNUPGHOME"
gpg --batch --quiet --passphrase '' --quick-generate-key 'sluis preview smoke (throwaway) <noreply@example.org>' ed25519 sign 1d 2>"$work/gpg.log" || { cat "$work/gpg.log" >&2; exit 1; }
key=$(gpg --batch --list-secret-keys --with-colons | awk -F: '$1 == "fpr" { print $10; exit }')
repository() { # repository NAME VERSION...: the signed repository of these builds, in $work/serve/NAME
    local name=$1 v; shift
    mkdir -p "$work/builds-$name"
    for v in "$@"; do cp -R "$builds/${v/\~/-}" "$work/builds-$name/"; done
    SLUIS_PACKAGES_TOOL=$tool "$root/tools/release/preview-repo.sh" "$work/builds-$name" "$work/serve/$name"
    "$root/tools/release/preview-sign.sh" "$work/serve/$name" "$key"
}
repository line "${chain[@]}"
[ -z "$old" ] || repository old "$old"

: >"$work/server.log" # before the server starts in the background, so that the loop below always has a file to read
"$tool" serve -dir "$work/serve" -addr 127.0.0.1:0 >"$work/server.log" 2>&1 &
server_pid=$!
url=
for _ in $(seq 1 50); do
    url=$(sed -n 's|^serving .* on \(http://127\.0\.0\.1:[0-9]*\)$|\1|p' "$work/server.log" | head -1)
    [ -z "$url" ] || break
    sleep 0.2
done
[ -n "$url" ] || { echo "preview-smoke: the server did not start:" >&2; cat "$work/server.log" >&2; exit 1; }

# What runs in a container. The scripts read SMOKE_URL (the repository of this line), SMOKE_KEY (the public key), SMOKE_SCENARIO,
# SMOKE_ORDER (versions of this line, ascending), SMOKE_CHAIN (the builds of this line, ascending, the build under test last),
# SMOKE_ALL (the packages of the build under test), and SMOKE_OLD and SMOKE_OLD_URL (the release of the numbering before this line and
# its repository, both empty when a host does not start from it).
# The distribution's packages come from the network, so a failed download is tried again (tools/ci/retry.sh), in the container too.
# shellcheck source=tools/ci/retry.sh
. "$root/tools/ci/retry.sh"
common="$(declare -f retry dnf_try)"'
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
    [ -n "$SMOKE_OLD" ] || return 0
    for b in $SMOKE_ORDER; do below "$b" "$SMOKE_OLD" || die "$SMOKE_OLD does not sort above $b"; done
    ok "$SMOKE_OLD, of the numbering before this line, sorts above them all: a host moves to this line by a downgrade"
}
# The host starts at the release before this line, when there is one, and takes each build of this line in turn. The step from that
# release is a downgrade that names the version; the last step is asked for.
upgrade_path() {
    local have= v
    if [ -n "$SMOKE_OLD" ]; then
        start_from_old
        at "$SMOKE_OLD" $host
        ok "at $SMOKE_OLD"
        use_line
        have=$SMOKE_OLD
    fi
    for v in $SMOKE_CHAIN; do
        if [ -n "$have" ] && { [ "$have" = "$SMOKE_OLD" ] || [ "$v" = "$new" ]; }; then
            stays "$have"
            ok "an ordinary upgrade stays at $have"
        fi
        if [ -n "$SMOKE_OLD" ] && [ "$have" = "$SMOKE_OLD" ]; then
            cross_to "$v"
            at "$v" $host
            ok "moved from $have to $v by a downgrade allowed by name"
        elif [ -n "$have" ] && [ "$v" = "$new" ]; then
            ask_for_the_newest
            at "$v" $host
            ok "upgraded to $v when asked"
        else
            install_at "$v"
            at "$v" $host
            ok "at $v"
        fi
        have=$v
    done
}
'
deb_script="$common"'
export DEBIAN_FRONTEND=noninteractive
mkdir -p /etc/apt/keyrings
printf "%s\n" "$SMOKE_KEY" >/etc/apt/keyrings/sluis-preview.asc
use_repository() { # use_repository URL: the one sluis repository of the host from here on
    echo "deb [signed-by=/etc/apt/keyrings/sluis-preview.asc] $1/apt preview main" >/etc/apt/sources.list.d/sluis-preview.list
    quiet apt-get update
    apt-cache policy sluis | grep -F "$1/apt" >/dev/null || { cat /tmp/log >&2; die "apt does not offer sluis from the signed repository"; }
}
use_line() { use_repository "$SMOKE_URL"; }
ver() { dpkg-query -W -f="\${Version}" "$1"; }
below() { dpkg --compare-versions "$1" lt "$2"; }
install_at() { quiet apt-get install -y $(printf "%s=$1 " $host); }
start_from_old() { use_repository "$SMOKE_OLD_URL"; install_at "$SMOKE_OLD"; }
cross_to() { quiet apt-get install -y --allow-downgrades $(printf "%s=$1 " $host); }
ask_for_the_newest() { quiet apt-get install -y -t preview $host; }
stays() {
    apt-get --simulate upgrade >/tmp/log
    ! grep "^Inst sluis" /tmp/log || die "an ordinary upgrade would move the host from $1"
    at "$1" $host
}
if [ "$SMOKE_SCENARIO" = fresh ]; then
    use_line
    in_order "dpkg --compare-versions"
    quiet apt-get install -y $SMOKE_ALL
    at "$new" $SMOKE_ALL
    ok "every package installs at $new: $SMOKE_ALL"
else
    [ -n "$SMOKE_OLD" ] || use_line
    upgrade_path
fi
[ -z "$(dpkg --audit)" ] || die "$(dpkg --audit)"
'
rpm_script="$common"'
printf "%s\n" "$SMOKE_KEY" >/etc/pki/rpm-gpg/sluis-preview.asc
# The mirror list of the distribution is tried first: where it gives nothing, its download host serves the rest of this script.
retry dnf_try dnf -y -q makecache >/dev/null
repo_file() { # repo_file ID URL: a repository that is off until a command enables it
    cat >"/etc/yum.repos.d/$1.repo" <<REPO
[$1]
name=sluis preview builds
baseurl=$2/dnf/\$basearch
enabled=0
repo_gpgcheck=1
gpgcheck=0
gpgkey=file:///etc/pki/rpm-gpg/sluis-preview.asc
REPO
}
repo_file sluis-preview "$SMOKE_URL"
[ -z "$SMOKE_OLD" ] || repo_file sluis-old "$SMOKE_OLD_URL"
use_line() { :; }
ver() { rpm -q --qf "%{version}" "$1"; }
below() { [ "$(rpm --eval "%{lua: print(rpm.vercmp(\"$1\", \"$2\"))}")" = -1 ]; }
install_at() { quiet dnf -y --enablerepo=sluis-preview install $(printf "%s-$1 " $host); }
start_from_old() { quiet dnf -y --enablerepo=sluis-old install $(printf "%s-$SMOKE_OLD " $host); }
cross_to() { quiet dnf -y --enablerepo=sluis-preview downgrade $(printf "%s-$1 " $host); }
ask_for_the_newest() { quiet dnf -y --enablerepo=sluis-preview upgrade "sluis*"; }
stays() {
    quiet dnf -y upgrade "sluis*"
    at "$1" $host
}
if [ "$SMOKE_SCENARIO" = fresh ]; then
    in_order "rpm.vercmp"
    quiet dnf -y --enablerepo=sluis-preview install $SMOKE_ALL
    at "$new" $SMOKE_ALL
    ok "every package installs at $new: $SMOKE_ALL"
else
    upgrade_path
fi
'

run() { # run PLATFORM SCENARIO: one fresh container with the script on its standard input, on the host network to reach the loopback server
    local script=$rpm_script
    [ "${family[$1]}" = rpm ] || script=$deb_script
    timeout 900 docker run --rm --interactive --name "preview-pkg-$$-$1-$2" --network host -e "SMOKE_URL=$url/line" -e "SMOKE_KEY=$(cat "$work/serve/line/keys/sluis-preview.asc")" \
        -e "SMOKE_SCENARIO=$2" -e "SMOKE_ORDER=${order[*]}" -e "SMOKE_CHAIN=${chain[*]}" -e "SMOKE_ALL=${all[*]}" \
        -e "SMOKE_OLD=$old" -e "SMOKE_OLD_URL=${old:+$url/old}" "${image[$1]}" bash -s <<<"$script"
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

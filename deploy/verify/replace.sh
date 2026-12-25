# How one release replaces the other on a node: which packages, and which command of the package manager. lifecycle.sh reads it
# (`source`); it runs nothing by itself. The caller has `fam` (deb or rpm), `way` (the answer of `versions.sh step` from the previous
# release to the release under test) and `x COMMAND`, which runs a command line on the node.
# shellcheck shell=bash
# shellcheck disable=SC2154 # fam and way are the caller's

specs() { # specs VERSION PACKAGE...: name=version for deb, name-version for rpm
    local v=$1 n sep='='
    shift
    [ "$fam" = rpm ] && sep='-'
    for n in "$@"; do printf '%s%s%s ' "$n" "$sep" "$v"; done
}

# pm_install and pm_downgrade: the output is in /tmp/pm.out on the node. apt has one command for both, which is why it names the
# downgrade it allows; dnf has two.
pm_install() { # VERSION PACKAGE...: install (or upgrade) the packages to the version
    case "$fam" in
    deb) x "export DEBIAN_FRONTEND=noninteractive; apt-get install -y -o Dpkg::Options::=--force-confold --allow-downgrades $(specs "$@") >/tmp/pm.out 2>&1" ;;
    rpm) x "dnf -y install $(specs "$@") >/tmp/pm.out 2>&1" ;;
    esac
}
pm_downgrade() { # VERSION PACKAGE...
    case "$fam" in
    deb) pm_install "$@" ;;
    rpm) x "dnf -y downgrade $(specs "$@") >/tmp/pm.out 2>&1" ;;
    esac
}
# pm_step STEP VERSION PACKAGE...: STEP is `upgrade` (to the release under test) or `downgrade` (back to the previous one). When the
# release under test has the lower number (way=downgrade), the command of each step is the other one.
pm_step() {
    local step=$1
    shift
    if { [ "$step" = upgrade ] && [ "$way" = downgrade ]; } || { [ "$step" = downgrade ] && [ "$way" = upgrade ]; }; then
        pm_downgrade "$@"
    else
        pm_install "$@"
    fi
}

# prefer_release VERSION: a step that names only some of the packages leaves the version of the others to the package manager, and apt
# takes the highest one the repository has. When the release under test has the lower number (way=downgrade), that is the previous
# release, whose packages do not fit. So apt is told which version is wanted, as an operator with both releases in one repository
# tells it. dnf finds the version that fits by itself.
prefer_release() {
    [ "$fam" = deb ] && [ "$way" = downgrade ] || return 0
    x "printf 'Package: sluis sluis-*\nPin: version %s\nPin-Priority: 1001\n' '$1' >/etc/apt/preferences.d/sluis-test"
}

# dpkg_settled LIST: LIST is the output of `dpkg -l`. No package in it is between two states: each is installed (ii), or it is not, with
# its configuration files kept (rc, what `apt-get remove` leaves) or without a trace (un).
dpkg_settled() { awk '/^[a-z][a-zA-Z]/ && $1 !~ /^(ii|rc|un)$/ { bad = 1 } END { exit bad }' <<<"$1"; }

# new_packages PREVIOUS RELEASE: each a list of package names, one a line. It prints the names that are new in RELEASE, and fails,
# naming them, when PREVIOUS has a package that RELEASE has not.
new_packages() {
    local gone
    gone=$(LC_ALL=C comm -23 <(LC_ALL=C sort -u <<<"$1") <(LC_ALL=C sort -u <<<"$2") | tr '\n' ' ')
    [ -z "$gone" ] || { echo "the previous release has packages that the release under test has not: ${gone% }" >&2; return 1; }
    LC_ALL=C comm -13 <(LC_ALL=C sort -u <<<"$1") <(LC_ALL=C sort -u <<<"$2")
}

# replaced INSTALLED VERSION PREVIOUS NEW: INSTALLED is the "name=version" lines of the node, PREVIOUS and NEW are names separated by
# blanks. Every package of the previous release is at VERSION, and anything else that is installed is one of NEW at VERSION (what the
# package manager brought as a dependency).
replaced() {
    local got=$1 v=$2 n line
    for n in $3; do grep -qxF -- "$n=$v" <<<"$got" || return 1; done
    while IFS= read -r line; do
        [ -n "$line" ] || continue
        case " $3 $4 " in *" ${line%%=*} "*) ;; *) return 1 ;; esac
        [ "${line#*=}" = "$v" ] || return 1
    done <<<"$got"
}

#!/usr/bin/env bash
# A download that fails because of the network is tried again: five tries with pauses of 5, 15, 30 and 60 seconds, 110 seconds of
# waiting in all. For the test scripts and the CI jobs only. Nothing here changes what a download checks: signatures of packages
# and digests of images stay as they are, and an error that is not the network's (a wrong digest, a missing package, an unknown
# manifest) fails after the same tries, with its own status and its own message.
#
# Sourced, it gives the functions. As a program, `retry.sh [FUNCTION] COMMAND...` runs the command through `retry`.
# A test script that runs dnf or apt in a container sends the functions there with `declare -f retry dnf_try`, so each of them
# needs nothing outside itself. RETRY_PAUSES (seconds, separated by spaces) is for the tests of this file.

# retry COMMAND...: run it until it works, at most once more than there are pauses. The status is that of the last try.
retry() {
	local pause n=1 rc
	local -a pauses
	read -r -a pauses <<<"${RETRY_PAUSES-5 15 30 60}"
	for pause in "${pauses[@]}" ''; do
		rc=0
		"$@" || rc=$?
		[ "$rc" -ne 0 ] || return 0
		[ -n "$pause" ] || break
		echo "retry: try $n of '${1-} ${2-} ${3-}' failed with status $rc; the next in $pause s" >&2
		sleep "$pause"
		n=$((n + 1))
	done
	echo "retry: '${1-} ${2-} ${3-}' failed $n times; giving up" >&2
	return "$rc"
}

# dnf_try COMMAND...: one try of a command that runs dnf. Where it fails, dnf's cache is dropped for the next try; and where it
# named the mirror list, the Rocky Linux repositories of this system are pointed at the official download host (the baseurl
# that their files carry, commented out) in place of the mirror list. Their gpgcheck and keys are not touched.
dnf_try() {
	local log rc=0 f
	log=$(mktemp)
	"$@" 2>"$log" || rc=$?
	cat "$log" >&2
	if [ "$rc" -ne 0 ]; then
		dnf clean all -q >/dev/null 2>&1 || true
		if grep -qi mirrorlist "$log"; then
			for f in "${RETRY_REPOS_DIR:-/etc/yum.repos.d}"/rocky*.repo; do
				grep -q '^#baseurl=http://dl\.rockylinux\.org/' "$f" 2>/dev/null || continue
				sed -i -e 's|^mirrorlist=|#mirrorlist=|' -e 's|^#baseurl=http://dl\.rockylinux\.org/|baseurl=https://dl.rockylinux.org/|' "$f"
				echo "retry: $f: the mirror list failed; dl.rockylinux.org is asked instead" >&2
			done
		fi
	fi
	rm -f "$log"
	return "$rc"
}

# retry_pull IMAGE...: docker pull, tried again, for each image that this computer does not hold.
retry_pull() {
	local i
	for i in "$@"; do
		docker image inspect "$i" >/dev/null 2>&1 || retry docker pull --quiet "$i" || return
	done
}

if [ "${BASH_SOURCE[0]:-}" = "$0" ]; then
	set -euo pipefail
	[ $# -gt 0 ] || { echo "usage: retry.sh COMMAND..." >&2; exit 2; }
	# retry_pull tries each of its images again by itself.
	case "$1" in retry_pull) "$@" ;; *) retry "$@" ;; esac
fi

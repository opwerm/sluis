# shellcheck shell=bash
# The keys of a board installation are pairs of an ML-KEM-1024 and a P-384 key (ADR 0101, docs/reference/signed-config.md).
# Sourced by boards.sh and prepare.sh.
#
# A successful `recipients` or `prepare` records `pair` in STATE/key-form. An installation from before the pairs has another
# value there, or a recipients file and no record: its data keys are wrapped for P-384 keys alone, and this release opens
# none of them.

refuse_older_installation() { # state: fails, and says why, when the state is of an installation with P-384 keys alone
	if [ -s "$1/key-form" ]; then
		[ "$(<"$1/key-form")" != pair ] || return 0
	else
		[ -s "$1/recipients" ] || return 0
	fi
	echo "boards: the keys of the installation in $1 are of the older form (P-384 keys alone), which this release does not open: make the installation new, with 'SLUIS_PURGE_STATE=1 just boards-undeploy' on every board and an empty state directory. Nothing was changed." >&2
	return 1
}

# The files of the state that hold pairs: `pairs` has the lines `board=ID PAIR`, the thumbprint of the board's wrapping key
# and its public pair, as `recipients` recorded them last.

# missing_pairs prints, for each thumbprint of IDS that has no pair on record, what is missing: the board that gave the
# thumbprint (RECORD has the lines `board=ID`) or, with no board on record, the thumbprint. PAIRS is a file as above.
missing_pairs() { # ids record pairs
	local i o owners
	while IFS= read -r i; do
		case "$i" in '' | \#* | ' '*) continue ;; esac
		owners=$(awk -F= -v i="$i" '$1 !~ /^#/ && $2 == i { print $1 }' "$2" 2>/dev/null || true)
		if [ -z "$owners" ]; then
			echo "the id $i (no board is recorded for it)"
			continue
		fi
		for o in $owners; do
			pair_of "$o" "$i" "$3" >/dev/null || echo "board $o"
		done
	done <"$1"
}

# pair_of prints the pair that BOARD gave with the thumbprint ID, and fails when there is none on record.
pair_of() { # board id pairs
	awk -v k="$1=$2" '$1 == k && NF == 2 { print $2; found = 1; exit } END { exit !found }' "$3" 2>/dev/null
}

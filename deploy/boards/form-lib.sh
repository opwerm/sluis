# shellcheck shell=bash
# The form of the keys of a board installation (ADR 0101, docs/reference/signed-config.md): pairs of an ML-KEM-1024 and a
# P-384 key, or the older P-384 keys. Sourced by boards.sh and prepare.sh.
#
# SLUIS_BOARDS_KEY_FORM says it for a run. Unset, the installation keeps the form that the last successful `recipients` or
# `prepare` recorded in STATE/key-form, and an installation with no record has P-384 keys: a redeploy changes nothing by
# itself. So a run of pairs stays one until a run says p384, which is the way back.

boards_key_form() { # state: prints pair or p384
	case "${SLUIS_BOARDS_KEY_FORM:-}" in
	pair | p384) echo "$SLUIS_BOARDS_KEY_FORM" ;;
	'')
		if [ -s "$1/key-form" ]; then cat "$1/key-form"; else echo p384; fi
		;;
	*)
		echo "boards: SLUIS_BOARDS_KEY_FORM is '$SLUIS_BOARDS_KEY_FORM', want pair or p384" >&2
		return 2
		;;
	esac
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

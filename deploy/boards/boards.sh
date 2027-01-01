#!/usr/bin/env bash
# Put the skeleton on the boards, take it off again, or look at it: `boards.sh deploy|undeploy|status|recipients|check|unlock|avc`.
# The recipes are `just boards-deploy`, `boards-undeploy`, `boards-status`, `boards-recipients`, `boards-key-check`,
# `boards-unlock` and `boards-avc`. rqlite, which the units need, is installed by `just boards-rqlite` (rqlite.sh) before the
# first deploy; undeploy and status look after it too.
#
# The KeyPlan lists the pairs of an ML-KEM-1024 and a P-384 key that may receive a wrap of a data key (ADR 0101; ADR 0006, "Who
# may receive a wrap"), and a board's pair is made at its first start, so the first deploy is two-phase, as `local.sh up` is:
#   1. just boards-prepare && just boards-deploy      the KeyPlan lists no board; key@ runs, and no actor has a data key
#   2. just boards-recipients                         runs key@'s check on each board and reads its wrapping key id and its
#                                                     pair into $SLUIS_BOARDS_STATE/recipients and pairs (default .cache/boards)
#   3. just boards-prepare && just boards-deploy      seeds the KeyPlan with those pairs and puts it on the boards
# A board that joins later takes the same three steps. `recipients` writes only when every board of the installation has given
# a pair; the wrapping key id is that of the pair's P-384 half and names the pair here. The state of an installation from
# before the pairs is refused (form-lib.sh).
#
# Switching the key driver of a board (software to the card, or back) changes its wrapping key, and a data key is wrapped
# only to the keys the KeyPlan lists (D-24), so the switch is a rewrap and goes ONE board at a time, with the others
# still on the key they have, because only a node that holds an old wrapping key can wrap the data keys for the new one:
#   1. SLUIS_BOARDS=<board> SLUIS_BOARDS_KEY_DRIVER=yubikey-piv SLUIS_BOARD_CARD_SERIALS=<board>=<serial> just boards-deploy
#      then `sluis node unlock` on that board. Its key@ makes a new wrapping key; it cannot open a data key yet, and the
#      other boards keep serving. The deploy first runs the board's checks, which write nothing (remote.sh preflight), then
#      marks the board as pending verification BEFORE it changes anything on it, and the mark stays whatever the deploy does
#      (a card board starts locked, so the wait for its units ends with the outcome "locked", exit status 0: see below). The mark is a file on the board itself,
#      /var/lib/sluis-state/dev/switch-pending (root, mode 0600), so a lost checkout cannot fail the guard open;
#      $SLUIS_BOARDS_STATE/switch-pending is a cache of it for the boards a run does not name. Name every board of the fleet
#      when in doubt: the guard reads the mark of each board the run names.
#   2. SLUIS_BOARDS=<board> SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 just boards-recipients
#      reads the new id and replaces that board's old id, and only that one, in $SLUIS_BOARDS_STATE/recipients.
#   3. just boards-prepare, then just boards-deploy for every board, with SLUIS_BOARDS_KEY_DRIVER UNSET: each board keeps the
#      key driver it runs, so no other board switches. The prepare seeds the KeyPlan again with the new id
#      and the boards load it.
#   4. The other boards' key@ wrap the data keys for the new id. Verify with `SLUIS_BOARDS=<board> just boards-key-check`
#      (key@'s own check: "pair listed: true", and it fails while the wrap set is incomplete). A pass is the only
#      thing that clears the board's mark.
#   5. Only then the next board: a deploy that would switch another board, and a switch-mode `recipients` for another board,
#      are refused while a board is pending.
# Rollback is the same five steps with SLUIS_BOARDS_KEY_DRIVER=software. The software key of a board stays in its state
# directory when the card is taken, so the board comes back with the same id. The wraps for the id that left the KeyPlan stay
# in the store, unused until the id is listed again; this script deletes none (key@ deletes them when the KeyPlan has the switch
# `remove_unlisted_wraps`: docs/operations/pairs.md, and SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS in prepare.sh). The signer pre-publishes the new token key of the board for 30 minutes before it signs, so a
# smoke right after the switch says the earliest time at which the key is active.
#
# The repository names no host. The boards come from the environment (the run.env of the build):
#   SLUIS_BOARDS                space-separated host names or addresses (required)
#   SLUIS_BOARD_SSH_USER        the SSH user, with passwordless sudo (required)
#   SLUIS_BOARD_SSH_AUTH_SOCK   the agent socket for ssh; SSH_AUTH_SOCK is the fallback. It is set for the ssh
#                               commands only, never exported for the whole script.
#   SLUIS_BOARD_SSH_OPTIONS     extra ssh arguments, split at white space, for every ssh of boards.sh, rqlite.sh and the smoke
#                               program, for example "-o UserKnownHostsFile=/path/to/known_hosts -o StrictHostKeyChecking=yes".
#                               A board that was reinstalled has a new host key; this is how a run trusts the new one without
#                               touching ~/.ssh/known_hosts. See ssh-lib.sh.
#   SLUIS_BOARD_BIN_DIR         must be /usr/libexec/sluis if set: the units are generated for it
#   SLUIS_BOARDS_ONLY           space-separated executables to deploy, as they sit in dist/arm64 (actors/store
#                               drivers/key/software ...); default: every executable that was built. The users of
#                               the groups a unit joins come along.
#   SLUIS_BOARDS_PROFILE        a named set of executables in place of SLUIS_BOARDS_ONLY (not both): `m1` is the twelve of the
#                               M1 spine on the boards, with the key driver of the run (software or yubikey-piv). cli/sluis, which
#                               boards-unlock runs on the board, is staged whatever the set says, when it was built.
#   SLUIS_BOARDS_CONSOLE        1 deploys the console and its front of entry too (default: not deployed, and stopped). Each board needs
#                               the pages (just console-build) in /usr/share/sluis/console first: docs/runtimes/bare-metal.md, "The console".
#   SLUIS_BOARDS_PROGRAMS       1 deploys programs too, with its port (default: not deployed, and stopped). Each board needs
#                               /etc/sluis/programs-dev.env, the address in a drop-in of the socket unit and a certificate first:
#                               docs/runtimes/bare-metal.md, "The port of programs".
#   SLUIS_BOARDS_CLOUDFLARE     1 deploys adapter-cloudflare too, the add-on that signs keys for R2 (default: not deployed, and
#                               stopped): docs/runtimes/bare-metal.md, "The adapter for Cloudflare".
#   SLUIS_BOARDS_SEED           the directory `just boards-prepare` made (default .cache/boards/seed): the plain
#                               config documents, the bootstrap file and the credentials. deploy installs them under
#                               /etc/sluis, and writes /etc/sluis/rqlite-dev.env with the board's own rqlite address.
#   SLUIS_BOARDS_RECIPIENTS_REPLACE  set to replace a recipients file that holds ids no board gave now (default: refuse)
#   SLUIS_BOARDS_RECIPIENTS_SWITCHED set, with SLUIS_BOARDS naming exactly one board, to say that this board switched its key
#                               driver: `recipients` replaces the id that board gave last time (recorded in
#                               $SLUIS_BOARDS_STATE/recipients.boards) with its new one and keeps every other id. Without
#                               it the file is refused when a board's id is gone. Rollback uses it too.
#   SLUIS_BOARDS_STATE          the directory of the harness state (default .cache/boards); `recipients` writes its file
#                               recipients there and `just boards-prepare` seeds the KeyPlan with it
#   SLUIS_RQLITE_PORT_HTTP      the port of the board's rqlite node (default 4001)
#   SLUIS_RQLITE_PORT_RAFT      its Raft port (default 4002); status needs it for the node id, which is the Raft address
#   SLUIS_BOARDS_KEY_DRIVER     the key driver of key@ for every board of the run: software or yubikey-piv. UNSET, each board keeps
#                               the key driver it runs now (a board with nothing deployed yet gets software), which is what
#                               the deploys of a rollout other than the switch want. The card driver replaces the software
#                               one on a board that gets it: its unit, a key@ unit that requires the card
#                               driver instead (installed in place of the default template), a drop-in that closes the
#                               card service (pcscd.socket) to everyone but the card driver and root, and, where pcscd
#                               is built with polkit, a polkit rule. pcscd is installed if it is missing. It needs drivers/key/yubikey-piv in
#                               dist/arm64, which `just build-arm64-native` makes and `just build-arm64` copies. Switching back is a deploy
#                               with software: the card driver is stopped and its drop-ins removed. A run that would switch
#                               the key driver of more than one board is refused (see the sequence above): set
#                               SLUIS_BOARDS_NO_DATA_KEYS=1 only for a first deploy where no actor has made a data key yet;
#                               it is not taken on trust: the deploy asks the rqlite node of each switching board (read
#                               only) and refuses when it holds a DataKeyWrap item.
#   SLUIS_BOARDS_BACKUP_DRIVER  the blob driver of the backup job of exporter@ for every board of the run: folder or s3.
#                               UNSET, each board keeps the one it runs now (none yet: folder). s3 installs the S3 driver's
#                               two units (the archives, the copy of the audit log) and an exporter@ unit that requires them
#                               instead of the folder driver; the operator puts the two buckets' files, the AWS config file,
#                               the certificate and the credential helper on the board first (docs/runtimes/bare-metal.md,
#                               "Backups to a bucket"), and the run refuses a board that lacks one of the files. It needs
#                               drivers/exporter/s3 in dist/arm64. Switching back is a deploy with folder. What one driver
#                               wrote is not moved to the other; before a switch, stop exporter@ and remove its log-copy.json
#                               (same page).
#   SLUIS_BOARD_CARD_SERIALS    the serial of each board's card: space-separated board=serial pairs (the board named as in
#                               SLUIS_BOARDS; a serial is 1 to 10 digits). Required for every deploy that reaches a board
#                               that runs the card driver, whether or not the run names SLUIS_BOARDS_KEY_DRIVER: with the
#                               key driver unset, a board that already runs the card driver keeps it, and its deploy needs
#                               its serial as a switch to the card driver does. A board that gets the software driver needs
#                               none. The run is refused (status 2) before it writes anything to a board (before the
#                               preflight, the pending mark and the deploy) when a board that gets the card driver has no
#                               serial. Only `deploy` reads it (with SLUIS_BOARDS_DRY_RUN=1 too, but only for a run that
#                               names the card driver, as that run reads no board); the other modes (undeploy, status,
#                               recipients, check, unlock, avc) and the smoke do not. The driver is bound to that card and adopts no other, so a
#                               genuine YubiKey that is not the board's is refused. The serial is written to
#                               /etc/sluis/yubikey-piv-dev.env on the board and is in no file of the repository.
#   SLUIS_BOARD_CARD_READERS    the reader of each board's card, for a board with more than one reader: board=name pairs on one
#                               line, separated by `;`, since a name holds spaces. The name is the exact PC/SC reader name
#                               (letters, digits, spaces and ._+()[]/-, at most 127). The driver connects to that reader only.
#                               A board that is not listed gets no name, and its driver opens the only reader there is and
#                               refuses several. Read by the same runs as the serials, written to the same file, and needed
#                               again at every redeploy. An entry that is not one of these refuses the run (status 2).
#   SLUIS_BOARDS_DRY_RUN=1      stage and print the plan; no ssh, no board touched
#   SLUIS_PURGE_STATE=1         undeploy also removes the state of the units (their keys)
#
# deploy copies only the executables that `just build-arm64` made, with the units, users and directories that go
# with them, then verifies the units and starts them in order. It is idempotent: a second run changes nothing but
# restarts the units. undeploy removes what the board's manifest lists (/etc/sluis/deployed-dev.manifest) and
# nothing else; rqlite is not in it: undeploy then stops and disables rqlited.service, and removes the package, the
# drop-in and /var/lib/rqlite only with SLUIS_PURGE_STATE=1 and only where rqlite.sh installed it (remote.sh rqlite-undeploy).
#
# deploy ends with `avc`, and `just boards-smoke` runs it after the smoke: on a board where SELinux is enforcing (read from
# /sys/fs/selinux/enforce) it prints the AVC and USER_AVC records since boot (ausearch -m AVC,USER_AVC -ts boot) and fails on an
# enforced denial in the domain of the units (unconfined_service_t), of the card service (pcscd_t, pcscd_var_run_t), of an
# executable of the deploy (its comm, from the manifest), or on a sluis or rqlite path; other records are warnings. It also fails
# when auditd is not running, because a denial from before it started is not visible (remote-lib.sh, avc_check).
#
# The end of a deploy (remote.sh, settle_units): after the units are started, each board waits up to 60 s until every unit is
# `active (running)` and has not restarted for about 6 s, and then asks its card driver whether it holds the PIN (`sluis node status`).
# A unit that is not settled, or that restarts, fails the board ("board B: deploy FAILED", exit 1) and the output holds the last lines
# of that unit's journal. (The "verify U: ok" lines come earlier and only say that the unit files read well.) The last line of the
# board's output is SLUIS-BOARD-STATE: `ok` is every unit up and the card driver unlocked (or a board with no card driver);
# `locked` is the card driver holding no PIN with nothing unsettled but units that wait for it (an actor that signs or opens a key
# when it starts exits with "unavailable: driver" until the PIN is given, and restarts, backing off from 2 s to 30 s, with no start limit); `failed` is
# anything else, a lock state that could not be read included. A locked board is not a failure: it ends "deployed, LOCKED", the exit
# status stays 0 for it, and the line names the command that gives the PIN (`boards-unlock`). A run that also has a failed board
# still exits 1.
#
# status: `boards-status` also prints one line for each board from its card driver: "board B: locked" or "board B: unlocked", and one
# for the rqlite firewall (firewall.sh): present and kept, or unconfirmed, absent or broken, which fail the run.
#
# A new KeyPlan and the first board: a locked board is released by a peer only when the peer verifies the request against the KeyPlan
# it holds, and the boards that were not deployed yet hold the old one, which does not list the new board's keys ("PIN release
# request is refused", why "unlisted"). So when the KeyPlan changes, the first board that is deployed locks (its card driver
# restarts) and nobody can release it: unlock it by hand (`boards-unlock`) and deploy the next ones after; once a board holds the new
# KeyPlan and is unlocked, the boards that are deployed after it are released by it. Deploy ONE board, unlock it, then the others.
#
# unlock: `boards-unlock` gives the PIN to the card driver of ONE board (SLUIS_BOARDS names it). The PIN is read from standard
# input (a pipe; on a terminal it is asked for without echo) and goes to `sudo /usr/bin/sluis node unlock <host> --boundary
# dev` on the board through the ssh session's standard input. It is never an argument of any command, an environment variable or
# a line of output. The ssh of the PIN is run with -T, before the options of the run, and a -t in the options, or
# StrictHostKeyChecking=no, in SLUIS_BOARD_SSH_OPTIONS refuses the command (accept-new warns). Tracing (bash -x) is turned off first.
# After the PIN is taken it asks the driver again (sluis node status) and waits for every unit again (remote.sh settle, up to 90 s), because
# a unit that loops never reaches systemd's "failed": it fails if the driver is still locked or a unit does not settle.
set -euo pipefail

mode=${1:?usage: boards.sh deploy|undeploy|status|recipients|check|unlock|avc}
cd "$(git rev-parse --show-toplevel)"
here=deploy/boards
units=$here/units
dist=${SLUIS_BOARDS_DIST:-dist/arm64} # a test points it at a tree of stand-ins

: "${SLUIS_BOARDS:?SLUIS_BOARDS is not set (source the run.env of the build)}"
: "${SLUIS_BOARD_SSH_USER:?SLUIS_BOARD_SSH_USER is not set}"
if [ "${SLUIS_BOARD_BIN_DIR:-/usr/libexec/sluis}" != /usr/libexec/sluis ]; then
	echo "boards: SLUIS_BOARD_BIN_DIR is ${SLUIS_BOARD_BIN_DIR}, but the units are generated for /usr/libexec/sluis" >&2
	exit 2
fi
agent=${SLUIS_BOARD_SSH_AUTH_SOCK:-${SSH_AUTH_SOCK:-}}
# shellcheck source=deploy/boards/ssh-lib.sh
. "$here/ssh-lib.sh"
# shellcheck source=deploy/boards/rqlite-lib.sh
. "$here/rqlite-lib.sh"
# shellcheck source=deploy/boards/remote-lib.sh
. "$here/remote-lib.sh" # rqlite_valid_ipv4; the rest of it is for the board
# shellcheck source=deploy/boards/firewall-lib.sh
. "$here/firewall-lib.sh" # firewall_allowed: what the rules of a board should admit
# shellcheck source=deploy/boards/form-lib.sh
. "$here/form-lib.sh"
dry=${SLUIS_BOARDS_DRY_RUN:-}
seed=${SLUIS_BOARDS_SEED:-.cache/boards/seed}
rqlite_port=${SLUIS_RQLITE_PORT_HTTP:-4001}
rqlite_raft_port=${SLUIS_RQLITE_PORT_RAFT:-4002}
only=${SLUIS_BOARDS_ONLY:-}
profile=${SLUIS_BOARDS_PROFILE:-}
boundary=dev
keydrv_set=${SLUIS_BOARDS_KEY_DRIVER:-} # unset: every board keeps the key driver it runs now (none yet: software)
keydrv=${keydrv_set:-software}
bkp_set=${SLUIS_BOARDS_BACKUP_DRIVER:-} # unset: every board keeps the backup driver it runs now (none yet: folder)
bkpdrv=${bkp_set:-folder}
state=${SLUIS_BOARDS_STATE:-.cache/boards}
case "$bkpdrv" in
folder | s3) ;;
*) echo "boards: SLUIS_BOARDS_BACKUP_DRIVER must be folder or s3, not '$bkpdrv'" >&2; exit 2 ;;
esac
case "$keydrv" in
software | yubikey-piv) ;;
*) echo "boards: SLUIS_BOARDS_KEY_DRIVER must be software or yubikey-piv, not '$keydrv'" >&2; exit 2 ;;
esac
case "$profile" in
'' | m1) ;;
*) echo "boards: SLUIS_BOARDS_PROFILE must be m1, not '$profile'" >&2; exit 2 ;;
esac
if [ -n "$profile" ] && [ -n "$only" ]; then
	echo "boards: SLUIS_BOARDS_PROFILE and SLUIS_BOARDS_ONLY are both set; name one of them" >&2
	exit 2
fi

# profile_only prints the executables of a profile, for the key driver of the stage that is being made. m1 is the spine of the first
# milestone as the boards run it: store, key, policy, signer, writer and entry, the three store drivers the config needs (the
# credential and file sources, rqlite), the key driver, and the two writer drivers.
profile_only() { # profile
	case "$1" in
	m1) echo "actors/store actors/key actors/policy actors/signer actors/writer actors/entry drivers/store/credential drivers/store/file drivers/store/rqlite drivers/key/$keydrv drivers/writer/fs drivers/writer/spool" ;;
	esac
}

# shellcheck disable=SC2206 # the boards are a space-separated list
boards=($SLUIS_BOARDS)
[ "${#boards[@]}" -gt 0 ] || { echo "boards: SLUIS_BOARDS is empty" >&2; exit 2; }
for b in "${boards[@]}"; do
	[[ "$b" =~ ^[A-Za-z0-9.-]+$ ]] || { echo "boards: refusing the board name '$b'" >&2; exit 2; }
done

# card_serial prints the serial of the card of a board, from SLUIS_BOARD_CARD_SERIALS, and fails when there is none.
card_serial() { # board
	local pair
	for pair in ${SLUIS_BOARD_CARD_SERIALS:-}; do
		if [ "${pair%%=*}" = "$1" ] && [[ "${pair#*=}" =~ ^[0-9]{1,10}$ ]]; then
			printf '%s\n' "${pair#*=}"
			return 0
		fi
	done
	echo "boards: no card serial for the board '$1': set SLUIS_BOARD_CARD_SERIALS to board=serial pairs" >&2
	return 1
}

# card_reader prints the reader name of the card of a board, from SLUIS_BOARD_CARD_READERS, or nothing when the board has none. It
# fails on a list it cannot read in full: an entry that is dropped would leave the choice of the reader to the driver.
card_reader() { # board
	local LC_ALL=C named=${SLUIS_BOARD_CARD_READERS:-} pair name found="" pairs
	local pattern='^[A-Za-z0-9][][A-Za-z0-9 ._+()/-]{0,126}$'
	[[ "$named" != *$'\n'* ]] || { echo "boards: SLUIS_BOARD_CARD_READERS is one line: board=name pairs separated by ';'" >&2; return 1; }
	IFS=';' read -ra pairs <<<"$named"
	for pair in ${pairs[@]+"${pairs[@]}"}; do
		pair=${pair#"${pair%%[! ]*}"} # spaces after the ';'
		[ -n "$pair" ] || continue
		name=${pair#*=}
		if [[ "$pair" != *=* ]] || ! [[ "$name" =~ $pattern ]]; then
			echo "boards: an entry of SLUIS_BOARD_CARD_READERS is not board=name with a reader name" >&2
			return 1
		fi
		[ "${pair%%=*}" = "$1" ] || continue
		[ -z "$found" ] || { echo "boards: SLUIS_BOARD_CARD_READERS names two readers for the board '$1'" >&2; return 1; }
		found=$name
	done
	printf '%s' "$found"
}

# card_named fails unless the card of a board is named well enough to write its file.
card_named() { # board
	card_serial "$1" >/dev/null && card_reader "$1" >/dev/null
}

# The names of the audit logs (docs/runtimes/bare-metal.md, "The audit log of each board"). Each board writes a log of its own with a
# key of its own, so each gets its own AuditLog: the id is the board's node name and the origin ends in it. A board that has a
# log keeps its id and origin, whatever they are: a changed name is refused by the writer, or begins another log. The names that
# were given are recorded in $state/log-names (board, id, origin; a line is never removed), so that a board that begins a new
# log, such as the replacement of a broken one, does not get a name that was used.

# log_name_script runs on a board, as root, with the board's AuditLog and the folder of its logs. It only reads.
log_name_script() {
	cat <<'SCRIPT'
set -eu
echo "node $(uname -n)"
if [ -e "$1" ]; then echo "document $(base64 <"$1" | tr -d '\n')"; fi
for d in "$2"/*; do
	[ -d "$d" ] || continue
	o=
	if [ -e "$d/checkpoint" ]; then o=$(head -n 1 "$d/checkpoint"); fi
	echo "log ${d##*/} $o"
done
echo end
SCRIPT
}

declare -A log_id=() log_origin=() log_kept=()

# log_name_used tells whether an id was given before, on record or to another board of this run.
log_name_used() { # id
	local b
	awk -v i="$1" '$1 !~ /^#/ && $2 == i { found = 1 } END { exit !found }' "$state/log-names" 2>/dev/null && return 0
	for b in "${!log_id[@]}"; do
		[ "${log_id[$b]}" != "$1" ] || return 0
	done
	return 1
}

# log_name_choose decides the id and origin of the audit log of a board and sets log_id and log_origin. It fails, and says why,
# when the board cannot be read or it cannot be decided without a risk of renaming a log.
log_name_choose() { # board
	local b=$1 out line node="" doc="" ended="" id origin name seed_id seed_origin i n
	local -a disk_id=() disk_origin=()
	if ! out=$(log_name_script | board_ssh "$b" "sudo -n bash -s -- /etc/sluis/config/$boundary/audit-log.jws /var/lib/sluis-state/$boundary/drv-writer-fs/audit"); then
		echo "boards: cannot read the audit log of the board '$b'; nothing was deployed" >&2
		return 1
	fi
	while IFS= read -r line; do
		case "$line" in
		"node "*) node=${line#node } ;;
		"document "*) doc=${line#document } ;;
		"log "*)
			read -r _ id origin <<<"$line"
			disk_id+=("$id")
			disk_origin+=("${origin:-}")
			;;
		end) ended=1 ;;
		esac
	done <<<"$out"
	if [ -z "$node" ] || [ -z "$ended" ]; then
		echo "boards: the board '$b' gave no full answer about its audit log; nothing was deployed" >&2
		return 1
	fi
	if [ -n "$doc" ]; then
		if ! line=$(printf '%s' "$doc" | base64 -d | jq -er '[.default.logs[] | select(.kind == "audit")] | select(length == 1) | .[0] | select((.id | type) == "string" and (.origin | type) == "string" and .id != "" and .origin != "") | "\(.id) \(.origin)"'); then
			echo "boards: the AuditLog that the board '$b' has names no single audit log with an id and an origin, so its name cannot be kept; nothing was deployed" >&2
			return 1
		fi
		read -r id origin <<<"$line"
		n=0
		for i in "${!disk_id[@]}"; do
			[ "${disk_id[$i]}" = "$id" ] || continue
			n=1
			if [ -n "${disk_origin[$i]}" ] && [ "${disk_origin[$i]}" != "$origin" ]; then
				echo "boards: the log '$id' of the board '$b' has the origin '${disk_origin[$i]}' and its AuditLog says '$origin'; nothing was deployed" >&2
				return 1
			fi
		done
		if [ "$n" = 0 ] && [ "${#disk_id[@]}" -gt 0 ]; then
			echo "boards: the AuditLog of the board '$b' names the log '$id', and the board holds only: ${disk_id[*]}; nothing was deployed" >&2
			return 1
		fi
		log_kept[$b]=1
		echo "board $b: keeps its audit log '$id' (origin $origin)"
	elif [ "${#disk_id[@]}" -gt 0 ]; then
		if [ "${#disk_id[@]}" -ne 1 ] || [ -z "${disk_origin[0]}" ]; then
			echo "boards: the board '$b' has no AuditLog and holds the log(s) ${disk_id[*]}, so which name to keep cannot be told; nothing was deployed" >&2
			return 1
		fi
		id=${disk_id[0]}
		origin=${disk_origin[0]}
		log_kept[$b]=1
		echo "board $b: has no AuditLog and holds the log '$id'; it keeps it (origin $origin)"
	else
		# A new log. The id is the node name up to its first dot, in lower case: an id holds no dot.
		name=${node%%.*}
		name=${name,,}
		if ! [[ "$name" =~ ^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$ ]] || [ "$name" = localhost ]; then
			echo "boards: the node name '$node' of the board '$b' cannot name its audit log: give the board a host name of letters, digits and hyphens; nothing was deployed" >&2
			return 1
		fi
		for i in "${!log_id[@]}"; do
			if [ "${log_id[$i]}" = "$name" ]; then
				echo "boards: the boards '$i' and '$b' would both write the audit log '$name': give each board its own host name; nothing was deployed" >&2
				return 1
			fi
		done
		id=$name
		n=1
		while log_name_used "$id"; do
			n=$((n + 1))
			id=$name-$n
		done
		if ! line=$(jq -er '[.default.logs[] | select(.kind == "audit")] | select(length == 1) | .[0] | "\(.id) \(.origin)"' "$seed/config/audit-log.jws"); then
			echo "boards: $seed/config/audit-log.jws names no single audit log; nothing was deployed" >&2
			return 1
		fi
		read -r seed_id seed_origin <<<"$line"
		if [ "${seed_origin%"/audit/$seed_id"}" = "$seed_origin" ]; then
			echo "boards: the origin '$seed_origin' of the seed does not end in /audit/$seed_id; nothing was deployed" >&2
			return 1
		fi
		origin=${seed_origin%"/audit/$seed_id"}/audit/$id
		[ "$id" = "$name" ] || echo "board $b: the name '$name' was used before, and a new log never takes an old name"
		echo "board $b: begins the audit log '$id' (origin $origin)"
	fi
	log_id[$b]=$id
	log_origin[$b]=$origin
}

# log_name_record keeps the name that a deployed board has.
log_name_record() { # board
	local line="$1 ${log_id[$1]} ${log_origin[$1]}"
	mkdir -p "$state"
	[ -f "$state/log-names" ] || echo "# the audit log of each board: board id origin (boards.sh deploy); no line is removed" >"$state/log-names"
	grep -qxF -- "$line" "$state/log-names" || printf '%s\n' "$line" >>"$state/log-names"
}

# Each board needs its own place in the bucket for the copy of its audit log: two boards in one place would write objects of the
# same names, and the destination keeps the first. The places are read from the boards' files and recorded in
# $state/log-copy-places, so that a run for one board sees the others.
declare -A copy_place=()
log_copy_place() { # board
	local b=$1 out bucket prefix other
	# shellcheck disable=SC2016 # expanded by the shell of the board
	if ! out=$(board_ssh_n "$b" "sudo -n sed -n 's/^SLUIS_LOG_COPY_BUCKET=/bucket /p; s/^SLUIS_LOG_COPY_PREFIX=/prefix /p' /etc/sluis/log-copy-s3-$boundary.env"); then
		echo "boards: cannot read /etc/sluis/log-copy-s3-$boundary.env of the board '$b'; nothing was deployed" >&2
		return 1
	fi
	bucket=$(sed -n 's/^bucket //p' <<<"$out" | tail -n 1 | tr -d "\"' \r")
	prefix=$(sed -n 's/^prefix //p' <<<"$out" | tail -n 1 | tr -d "\"' \r")
	if [ -z "$bucket" ]; then
		echo "boards: /etc/sluis/log-copy-s3-$boundary.env of the board '$b' names no SLUIS_LOG_COPY_BUCKET; nothing was deployed" >&2
		return 1
	fi
	copy_place[$b]="$bucket $prefix"
	for other in "${!copy_place[@]}"; do
		[ "$other" != "$b" ] || continue
		[ "${copy_place[$other]}" != "${copy_place[$b]}" ] || { log_copy_refuse "$other" "$b"; return 1; }
	done
	[ -s "$state/log-copy-places" ] || return 0
	while read -r other bucket_other prefix_other; do
		case "$other" in '' | \#*) continue ;; esac
		# A board of this run is read above, as it is now.
		case " ${boards[*]} " in *" $other "*) continue ;; esac
		[ "$bucket_other $prefix_other" != "${copy_place[$b]}" ] || { log_copy_refuse "$other" "$b"; return 1; }
	done <"$state/log-copy-places"
}
log_copy_refuse() { # board board
	echo "boards: the boards '$1' and '$2' copy their audit logs to the same bucket and prefix: give each board its own SLUIS_LOG_COPY_PREFIX in /etc/sluis/log-copy-s3-$boundary.env (a board that is gone: remove its line from $state/log-copy-places); nothing was deployed" >&2
}
log_copy_record() { # board
	mkdir -p "$state"
	{
		echo "# where each board copies its audit log: board bucket prefix (boards.sh deploy)"
		[ ! -f "$state/log-copy-places" ] || awk -v b="$1" '$1 !~ /^#/ && $1 != b' "$state/log-copy-places"
		echo "$1 ${copy_place[$1]}"
	} >"$tmp/places"
	cat "$tmp/places" >"$state/log-copy-places"
}

# seed_is_plain refuses a seed whose documents are signed (a JWS: a JSON object with a `payload` string and a `signatures`
# list), as an older `boards-prepare` made them: no configuration is signed any more, and store@ and key@ refuse such a
# document as not plain, so a deploy of these binaries with that seed would leave every board without config. It only reads
# the files of the seed on this machine; nothing runs on a board.
seed_is_plain() {
	command -v jq >/dev/null || { echo "boards: jq is needed to check the seed (it is in devbox)" >&2; return 1; }
	local f n=0
	for f in "$seed"/config/*.jws; do
		[ -e "$f" ] || continue
		n=$((n + 1))
		# A Cedar or YAML document is not JSON, and jq fails on it: that is a plain document.
		if jq -e 'type == "object" and (.payload | type) == "string" and (.signatures | type) == "array"' "$f" >/dev/null 2>&1; then
			echo "boards: $(basename "$f") in $seed is a signed document, and no configuration is signed: seed it again: just boards-prepare" >&2
			return 1
		fi
	done
	[ "$n" -gt 0 ] || { echo "boards: $seed/config holds no document: just boards-prepare" >&2; return 1; }
}

# stage builds the tree the board receives, from dist/arm64 and deploy/boards/units. Only executables that exist
# are staged, and so only their units; the users and directories come as the files of their packages (<package>.sysusers and
# <package>.tmpfiles, the same files the packages ship), together with those of the packages whose groups a unit joins.
stage() { # dir
	local s=$1 instance template binary package needs stem name n sel=$only tokencert=0
	[ -z "$profile" ] || sel=$(profile_only "$profile")
	# ca runs only where the Boundary that prepare seeded turns the token certificate on (SLUIS_BOARDS_X509_INTERMEDIATE=1); the
	# core leaves it off and runs no ca (decision X1 A; ADR 0044, ADR 0006 "The token certificate"). A board that ran ca from an
	# earlier deploy has it stopped and disabled by the deploy (drop.tsv, remote.sh).
	[ "$(jq -r '.default.token_certificate // false' "$state/config/boundary.json" 2>/dev/null)" != true ] || tokencert=1
	mkdir -p "$s/files/bin" "$s/files/systemd" "$s/files/sysusers" "$s/files/tmpfiles" "$s/files/uids"
	: >"$s/plan.tsv"
	: >"$s/drop.tsv"
	local -A want=()
	[ -f "$units/index.tsv" ] || { echo "boards: no $units/index.tsv: run 'just units-gen'" >&2; return 1; }
	while IFS=$'\t' read -r instance template _kind binary _user _uid package needs; do
		[[ "$instance" != '#'* ]] || continue
		# The two key drivers serve one socket: a board runs the one that was asked for.
		case "$binary" in
		drivers/key/software) [ "$keydrv" = software ] || continue ;;
		drivers/key/yubikey-piv) [ "$keydrv" = yubikey-piv ] || continue ;;
		# The two blob drivers of the backup job serve one socket too, for the archives and for the copy of the audit log. The
		# folder driver's unit that reads the log runs with either.
		drivers/exporter/fs) [ "$bkpdrv" = folder ] || [ "$template" = sluis-drv-exporter-fs-log@.service ] || continue ;;
		drivers/exporter/s3) [ "$bkpdrv" = s3 ] || continue ;;
		actors/ca) [ "$tokencert" = 1 ] || { printf '%s\n' "$instance" >>"$s/drop.tsv"; continue; } ;;
		# The console serves nobody without its client in the Boundary, and systemd skips its front on a board without the pages, which
		# the wait for the units would take for a failure. So both are staged only when they are asked for.
		actors/console) [ "${SLUIS_BOARDS_CONSOLE:-0}" = 1 ] || { printf '%s\n' "$instance" >>"$s/drop.tsv"; continue; } ;;
		actors/entry) [ "$template" != sluis-entry-console@.service ] || [ "${SLUIS_BOARDS_CONSOLE:-0}" = 1 ] || { printf '%s\n' "$instance" >>"$s/drop.tsv"; continue; } ;;
		# programs has a port, and its two units are skipped on a board without /etc/sluis/programs-<boundary>.env
		# (docs/runtimes/bare-metal.md), where the wait for the units would take them for ones that failed. So they are staged only
		# when they are asked for.
		actors/programs) [ "${SLUIS_BOARDS_PROGRAMS:-0}" = 1 ] || { printf '%s\n' "$instance" >>"$s/drop.tsv"; continue; } ;;
		# An add-on: an installation without Cloudflare has neither the program nor its unit.
		actors/adapter-cloudflare) [ "${SLUIS_BOARDS_CLOUDFLARE:-0}" = 1 ] || { printf '%s\n' "$instance" >>"$s/drop.tsv"; continue; } ;;
		esac
		[ -f "$dist/$binary" ] || continue
		if [ -n "$sel" ]; then
			case " $sel " in *" $binary "*) ;; *) continue ;; esac
		fi
		mkdir -p "$s/files/bin/$(dirname "$binary")"
		install -m 0755 "$dist/$binary" "$s/files/bin/$binary"
		cp "$units/$template" "$s/files/systemd/$template"
		printf '%s\t%s\n' "$instance" "$template" >>"$s/plan.tsv"
		want["$package"]=1 # the package's files: a driver with a unit per port (rqlite) is one package
		if [ "$needs" != - ]; then
			IFS=, read -ra ns <<<"$needs"
			for n in "${ns[@]}"; do want["$n"]=1; done
		fi
	done <"$units/index.tsv"
	[ -s "$s/plan.tsv" ] || { echo "boards: no executable in $dist has a unit: run 'just build-arm64' first" >&2; return 1; }
	# The CLI has no unit. It is staged for boards-unlock, which runs it on the board, whatever SLUIS_BOARDS_ONLY says.
	if [ -f "$dist/cli/sluis" ]; then
		mkdir -p "$s/files/cli"
		install -m 0755 "$dist/cli/sluis" "$s/files/cli/sluis" # installed as /usr/bin/sluis, where the packages put it
	else
		echo "boards: warning: no $dist/cli/sluis, so boards-unlock has nothing to run on the boards, and the lock of a card board cannot be read, so its deploy ends failed: run 'just build-arm64'" >&2
	fi
	if [ "$keydrv" = yubikey-piv ]; then
		[ -f "$s/files/systemd/sluis-key@.service" ] || { echo "boards: the card driver needs key@ in the plan (SLUIS_BOARDS_ONLY leaves out actors/key)" >&2; return 1; }
		[ -f "$dist/drivers/key/yubikey-piv" ] || { echo "boards: no $dist/drivers/key/yubikey-piv: run 'just build-arm64-native' and 'just build-arm64' first" >&2; return 1; }
		grep -q '^sluis-drv-key-yubikey-piv@' "$s/plan.tsv" || { echo "boards: SLUIS_BOARDS_ONLY leaves out drivers/key/yubikey-piv" >&2; return 1; }
		mkdir -p "$s/files/card"
		cp "$units/pcscd-socket.dropin" "$units/pcsc-polkit.rules" "$s/files/card/"
		# The group of the card service's socket is made by the sysusers file of the card driver's package, with its user.
		cp "$units/sluis-key@.service.card" "$s/files/systemd/sluis-key@.service" # key@ after the card driver, in place of the default
	fi
	if [ "$bkpdrv" = s3 ]; then
		[ -f "$s/files/systemd/sluis-exporter@.service" ] || { echo "boards: the S3 backup driver needs exporter@ in the plan (SLUIS_BOARDS_ONLY or the profile leaves out actors/exporter)" >&2; return 1; }
		[ -f "$dist/drivers/exporter/s3" ] || { echo "boards: no $dist/drivers/exporter/s3: run 'just build-arm64' first" >&2; return 1; }
		grep -q '^sluis-drv-exporter-s3@' "$s/plan.tsv" || { echo "boards: SLUIS_BOARDS_ONLY leaves out drivers/exporter/s3" >&2; return 1; }
		cp "$units/sluis-exporter@.service.s3" "$s/files/systemd/sluis-exporter@.service" # exporter@ with the S3 driver, in place of the default
	fi
	want["sluis"]=1 # the package `sluis`: the base directories of every unit, and the users of policy and entry
	# The uids of the boundary's block, which the units read as ${SLUIS_UID_<NAME>} (UIDsFile in tools/gen/units).
	cp "$units/uids.env" "$s/files/uids/uids.env"
	for stem in "${!want[@]}"; do
		name=$stem
		[ "$stem" != sluis ] || name=sluis-base # sluis-dev.conf would not be a name of the deploy (sluis-*-dev.conf)
		[ ! -f "$units/$stem.sysusers" ] || cp "$units/$stem.sysusers" "$s/files/sysusers/$name-dev.conf"
		[ ! -f "$units/$stem.tmpfiles" ] || cp "$units/$stem.tmpfiles" "$s/files/tmpfiles/$name-dev.conf"
	done
	install -m 0755 "$here/remote.sh" "$s/remote.sh"
	install -m 0644 "$here/remote-lib.sh" "$s/remote-lib.sh"
	# The seed: public documents and the credentials, every board alike. The rqlite address and the AuditLog are per board
	# and are written by run_on.
	if [ -d "$seed/config" ]; then
		seed_is_plain || return 1
		mkdir -p "$s/files/etc"
		cp -r "$seed/config" "$s/files/etc/config"
		cp "$seed/bootstrap.yaml" "$s/files/etc/bootstrap.yaml"
		[ ! -d "$seed/credentials" ] || cp -r "$seed/credentials" "$s/files/etc/credentials"
	else
		echo "boards: no seed in $seed: the units will start without config (run 'just boards-prepare')" >&2
	fi
}

# board_has_tar refuses, with the fix, a board that has no tar: the stage reaches the board as a tar stream over ssh, and the Rocky
# image of the boards is built without it (docs/runtimes/bare-metal.md, "What a board needs before the first deploy"). A board that cannot be
# reached is told apart from one that has no tar.
board_has_tar() { # board
	local rc=0
	board_ssh_n "$1" 'command -v tar >/dev/null 2>&1' || rc=$?
	case "$rc" in
	0) return 0 ;;
	1) echo "boards: the board '$1' has no tar, which the deploy uses to unpack what it sends. Install it there (dnf install tar, or apt-get install tar) and run again; the Rocky 10 image of the boards lacks tar, audit and policycoreutils-python-utils." >&2 ;;
	*) echo "boards: cannot reach the board '$1' over ssh (status $rc); if it was reinstalled, its host key changed: see SLUIS_BOARD_SSH_OPTIONS" >&2 ;;
	esac
	return 1
}

# board_has_nft refuses, with the fix, a board that has no nft, before a deploy sends anything: boards-firewall needs /usr/sbin/nft and
# used to find it missing only when it applied the rules, after the board was otherwise ready (docs/runtimes/bare-metal.md, "What a
# board needs before the first deploy"). The package is not installed by the deploy and the service it ships stays disabled.
board_has_nft() { # board
	local rc=0
	board_ssh_n "$1" 'test -x /usr/sbin/nft' || rc=$?
	case "$rc" in
	0) return 0 ;;
	1) echo "boards: the board '$1' has no /usr/sbin/nft, which boards-firewall needs. Install it there (apt-get install nftables, or dnf install nftables; the package leaves nftables.service disabled, which is as it should be) and run again." >&2 ;;
	*) echo "boards: cannot reach the board '$1' over ssh (status $rc); if it was reinstalled, its host key changed: see SLUIS_BOARD_SSH_OPTIONS" >&2 ;;
	esac
	return 1
}

# bare_stage makes a stage with remote.sh and nothing to deploy, for the modes that only look: status, undeploy, avc, rqlite-*.
bare_stage() { # dir
	mkdir -p "$1/files"
	: >"$1/plan.tsv"
	install -m 0755 "$here/remote.sh" "$1/remote.sh"
	install -m 0644 "$here/remote-lib.sh" "$1/remote-lib.sh"
}

# run_on copies the stage to the board, runs remote.sh as root there and removes the stage.
run_on() { # board mode stage
	local b=$1 m=$2 s=$3 d rc=0 errexit
	board_has_tar "$b" || return 1
	case "$m" in deploy | preflight) board_has_nft "$b" || return 1 ;; esac
	d=$(board_ssh_n "$b" mktemp -d)
	if [ "$m" = deploy ] && [ -d "$s/files/etc" ]; then
		# The board's own rqlite node, per D-13 (no TLS, no authentication yet).
		printf 'SLUIS_RQLITE_URL=http://%s:%s\n' "$b" "$rqlite_port" >"$s/files/etc/rqlite.env"
	fi
	if [ "$m" = deploy ] && [ -n "${log_id[$b]:-}" ]; then
		# The board's own audit log. The stage is shared by boards: the document is written anew for each.
		jq --arg id "${log_id[$b]}" --arg origin "${log_origin[$b]}" '(.default.logs[] | select(.kind == "audit")) |= (.id = $id | .origin = $origin)' \
			"$seed/config/audit-log.jws" >"$s/files/etc/config/audit-log.jws" || {
			# The caller tests the status of this function, so set -e is off here: a stage without the board's name is not sent.
			board_ssh_n "$b" "rm -rf '$d'"
			return 1
		}
	fi
	if [ "$m" = deploy ] && [ -d "$s/files/card" ]; then
		# The driver is bound to this board's card.
		printf 'SLUIS_CARD_SERIAL=%s\n' "$(card_serial "$b")" >"$s/files/card/yubikey-piv.env"
		# And, where the run names it, to the one reader it connects to. The stage is shared by boards: the file is written anew
		# above for each, so no board gets the name of another.
		local reader
		reader=$(card_reader "$b")
		[ -z "$reader" ] || printf 'SLUIS_CARD_READER="%s"\n' "$reader" >>"$s/files/card/yubikey-piv.env"
	fi
	tar -C "$s" -cf - . | board_ssh "$b" "tar -xf - -C '$d'"
	if [ -n "${run_on_log:-}" ]; then
		# The output goes on to the terminal and into a file, which the caller reads for the line "SLUIS-BOARD-STATE: ..." of
		# remote.sh; the status is the one of the ssh, not of tee.
		: >"$run_on_log"
		# errexit is off for the pipeline, because "|| true" after it would overwrite PIPESTATUS.
		case $- in *e*) errexit=1 ;; *) errexit=0 ;; esac
		set +e
		board_ssh_n "$b" "sudo -n env SLUIS_PURGE_STATE='${SLUIS_PURGE_STATE:-}' bash '$d/remote.sh' $m '$d'" | tee "$run_on_log"
		rc=${PIPESTATUS[0]}
		if [ "$errexit" = 1 ]; then set -e; fi
	else
		board_ssh_n "$b" "sudo -n env SLUIS_PURGE_STATE='${SLUIS_PURGE_STATE:-}' bash '$d/remote.sh' $m '$d'" || rc=$?
	fi
	board_ssh_n "$b" "rm -rf '$d'"
	return "$rc"
}

# board_key_driver prints which key driver a board runs now: software, yubikey-piv, or none (neither unit exists: nothing
# deployed yet). Each unit is asked on its own and its LoadState is read, because `systemctl is-enabled A B` stops at the first
# unit that does not exist and prints nothing for the rest on systemd 249 (Ubuntu 22.04), and a software board has no card unit.
board_key_driver() { # board
	local out card sw
	# shellcheck disable=SC2016 # the loop runs on the board
	out=$(board_ssh_n "$1" 'for u in sluis-drv-key-yubikey-piv@dev.service sluis-drv-key-software@dev.service; do
printf "%s %s %s\n" "$u" "$(systemctl show -p LoadState --value "$u" 2>/dev/null)" "$(systemctl show -p UnitFileState --value "$u" 2>/dev/null)"
done') || {
		echo "boards: cannot read the key driver of the board '$1'" >&2
		return 1
	}
	# One line per unit: name, LoadState (loaded, not-found, masked, error), UnitFileState (empty when the unit does not exist).
	card=$(unit_kind "$out" sluis-drv-key-yubikey-piv@dev.service) || { echo "boards: the board '$1' gave an unreadable state for the card driver unit" >&2; return 1; }
	sw=$(unit_kind "$out" sluis-drv-key-software@dev.service) || { echo "boards: the board '$1' gave an unreadable state for the software driver unit" >&2; return 1; }
	# none only when neither unit exists. A board where neither is enabled but a unit exists (a deploy that stopped half way
	# through a switch), masked, static or erroring units are not a state this script knows, and it goes no further.
	case "$card:$sw" in
	enabled:enabled)
		echo "boards: the board '$1' has both key drivers enabled; fix that first" >&2
		return 1
		;;
	enabled:*) echo yubikey-piv ;;
	*:enabled) echo software ;;
	absent:absent) echo none ;;
	*)
		echo "boards: the board '$1' has no enabled key driver (card: $card, software: $sw): a deploy may have stopped half way through a switch. Deploy the driver it should run, or look at the board, before anything else." >&2
		return 1
		;;
	esac
}

# board_backup_driver prints which blob driver the backup job of a board has now: s3 when the deploy enabled its unit, else
# folder (the default, also of a board with nothing deployed). It fails when the board cannot be read.
board_backup_driver() { # board
	local out
	out=$(board_ssh_n "$1" 'systemctl show -p UnitFileState --value sluis-drv-exporter-s3@dev.service 2>/dev/null || true') || {
		echo "boards: cannot read the backup driver of the board '$1'" >&2
		return 1
	}
	if [ "$out" = enabled ]; then echo s3; else echo folder; fi
}

# board_has_s3_files refuses, before anything is written, a board that gets the S3 backup driver and lacks a file the operator
# puts there (docs/runtimes/bare-metal.md, "Backups to a bucket"): the unit would not start and exporter@ would be down.
board_has_s3_files() { # board
	# shellcheck disable=SC2016 # the loop runs on the board
	board_ssh_n "$1" 'for f in /etc/sluis/backup-s3-dev.env /etc/sluis/log-copy-s3-dev.env /etc/sluis/backup-s3-dev.aws /etc/sluis/credentials/dev/sluis-drv-exporter-s3/backup-s3.crt /etc/sluis/credentials/dev/sluis-drv-exporter-s3/backup-s3.key; do sudo -n test -f "$f" || { echo "boards: missing on the board: $f" >&2; exit 1; }; done' || {
		echo "boards: the board '$1' is not ready for the S3 backup driver" >&2
		return 1
	}
}

# unit_kind reads the line of one unit in the answer of board_key_driver: enabled, disabled, or absent (LoadState not-found).
# Any other state (masked, error, static, ...) is an error.
unit_kind() { # answer unit
	local line load file
	line=$(printf '%s\n' "$1" | awk -v u="$2" '$1 == u { print $2 " " $3 }')
	load=${line%% *}
	file=${line#* }
	case "$load:$file" in
	loaded:enabled) echo enabled ;;
	loaded:disabled | loaded:static) echo disabled ;; # a driver has no [Install]: without the deploy's link it is static
	not-found:*) echo absent ;;
	*) return 1 ;;
	esac
}

# board_data_keys prints how many DataKeyWrap items the board's rqlite node holds, from a read-only query of its own node, at the
# address the actors use (http://<board>:<port>, as run_on writes it to rqlite.env; the board name resolves on the board) (the
# key of an item is <boundary>/<tenant>/<kind>/<id>). The query is read on the board by rqlite_get (bash and /dev/tcp), because the
# images of the boards carry no curl (Ubuntu 26.04 has none). A node whose table does not exist yet holds none. It fails when the
# answer cannot be read, whatever the reason (no ssh, no node, an answer that is not a 200, a body without a count): the guard
# that uses it refuses then.
board_data_keys() { # board
	local out q
	# q=SELECT count(*) FROM durable_items WHERE key LIKE '%/data-key-wrap/%', percent-encoded.
	q='SELECT%20count(*)%20FROM%20durable_items%20WHERE%20key%20LIKE%20%27%25/data-key-wrap/%25%27'
	out=$(rqlite_get "$1" "$1" "$rqlite_port" "/db/query?q=$q") || return 1
	if [[ "$out" == *'no such table'* ]]; then echo 0; return 0; fi
	sed -n 's/.*"values":\[\[\([0-9][0-9]*\)\]\].*/\1/p' <<<"$out" | grep -E '^[0-9]+$' || return 1
}

# The mark that a board switched its key driver and has not been verified. The board's own file is the truth:
# /var/lib/sluis-state/dev/switch-pending (root, mode 0600), so that a lost checkout of the operator cannot make the guard fail
# open. $state/switch-pending is a cache of it for the boards a run does not name. The mark is made after the board passed the
# checks of remote.sh preflight, which write nothing, and BEFORE the deploy of the board, and it stays whatever the deploy does
# (a deploy that fails after the switch leaves the new driver enabled, and a card board that is only locked ends 0 with the outcome "locked"); only `check`
# clears it.
pending_file=$state/switch-pending
marker=/var/lib/sluis-state/dev/switch-pending
board_marker_set() { # board
	board_ssh_n "$1" "sudo -n sh -c 'umask 077; mkdir -p $(dirname "$marker") && date -u +%Y-%m-%dT%H:%M:%SZ >$marker'"
}
board_marker_clear() { # board
	board_ssh_n "$1" "sudo -n rm -f $marker"
}
board_marker_get() { # board: prints the mark, nothing when there is none; fails when the board cannot be read
	board_ssh_n "$1" "sudo -n sh -c 'if [ -e $marker ]; then cat $marker; fi'"
}
# pending_has_other prints a board other than the given ones that is pending, from the marks of the boards this run names and
# from the cache of the others, and returns 0 if there is one. A board that cannot be read counts as pending (fail closed).
pending_has_other() { # board...
	local p b skip
	for b in "${boards[@]}"; do
		skip=0
		for p in "$@"; do [ "$b" = "$p" ] && skip=1; done
		[ "$skip" = 0 ] || continue
		if ! m=$(board_marker_get "$b"); then printf '%s\n' "$b"; return 0; fi
		if [ -n "$m" ]; then printf '%s\n' "$b"; return 0; fi
	done
	if [ -s "$pending_file" ]; then
		while read -r p; do
			[ -n "$p" ] || continue
			skip=0
			for b in "$@"; do [ "$b" = "$p" ] && skip=1; done
			[ "$skip" = 1 ] || { printf '%s\n' "$p"; return 0; }
		done <"$pending_file"
	fi
	return 1
}

# A data key of the purpose `evidence` that no backup holds is lost with the nodes, and so are the entries sealed under it. After the
# check of every board, boards-key-check holds the newest time that the checks gave against the newest backup that a board records
# (the store is shared, the record of exporter@ is each board's own). It warns, and leaves the exit status as the checks set it.
ev_said=0 ev_keys=0 ev_undated=0 ev_newest=0 ev_backup=0 ev_unread=""
# evidence_note takes what one board's check printed, and reads that board's record of its last backup.
evidence_note() { # board output
	local b=$1 out=$2 n state at
	n=$(printf '%s\n' "$out" | sed -n 's/^evidence data keys: \([0-9]*\)$/\1/p' | head -1)
	if [ -n "$n" ]; then
		ev_said=1
		[ "$n" -le "$ev_keys" ] || ev_keys=$n
		n=$(printf '%s\n' "$out" | sed -n 's/^evidence data keys that do not say when they were made: \([0-9]*\)$/\1/p' | head -1)
		[ "${n:-0}" -le "$ev_undated" ] || ev_undated=$n
		n=$(printf '%s\n' "$out" | sed -n 's/^newest evidence data key made at: \([0-9]*\) .*/\1/p' | head -1)
		[ "${n:-0}" -le "$ev_newest" ] || ev_newest=$n
	fi
	# An archive that is still pending is not finished: it has no fact in the audit log yet.
	if state=$(board_ssh_n "$b" "sudo -n sh -c 'f=/var/lib/sluis-state/dev/exporter/job-state.json; [ ! -e \"\$f\" ] || cat \"\$f\"'") &&
		at=$(printf '%s' "$state" | jq -r 'if .last and (.pending.path? != .last.path) then .last.at else 0 end'); then
		[ "${at:-0}" -le "$ev_backup" ] || ev_backup=$at
	else
		ev_unread="$ev_unread $b"
	fi
}
# evidence_report says what the notes add up to.
evidence_report() {
	local w="WARNING evidence-key-not-backed-up:" unread=""
	[ -z "$ev_unread" ] || unread=" The backup record was not read on:$ev_unread."
	if [ "$ev_said" = 0 ]; then
		echo "$w whether a backup holds the evidence data keys cannot be told: no board's key@ check named them (update key@).$unread" >&2
	elif [ "$ev_keys" = 0 ]; then
		return 0
	elif [ "$ev_newest" -ge "$ev_backup" ] && [ "$ev_newest" != 0 ]; then
		echo "$w no board looked at records a finished backup that began after the newest evidence data key was made: entries sealed under it cannot be opened again after all nodes are lost. Ask for a backup (systemctl kill -s SIGUSR1 sluis-exporter@dev.service on a board) and run this again.$unread" >&2
	elif [ "$ev_backup" = 0 ]; then
		echo "$w there are evidence data keys, and no board looked at records a finished backup: entries sealed under them cannot be opened again after all nodes are lost.$unread" >&2
	elif [ "$ev_undated" != 0 ]; then
		echo "$w whether a backup holds $ev_undated evidence data keys cannot be told: they do not say when they were made.$unread" >&2
	else
		echo "evidence data keys: a finished backup that began after the newest one was made is recorded on a board; that it opens was not checked.$unread"
	fi
}

# key_check runs the `check` command of key@ on a board with the flags of its unit, as local.sh does (never from the
# journal, which can hold the id of a key that was purged). It prints what check printed and exits with its status.
# With `--wraps` the check also counts, over every tenant, the data keys that lack a wrap, and fails while there are any.
key_check() { # board [--wraps]
	board_ssh "$1" "sudo -n bash -s -- ${2:-}" <<'REMOTE'
set -eu
extra=${1:-}
u=sluis-key@dev.service
exec_start=$(systemctl show -p ExecStart --value "$u")
argv=$(printf '%s\n' "$exec_start" | sed -n 's/.*argv\[\]=\(.*\) ; ignore_errors=.*/\1/p' | head -1)
[ -n "$argv" ] || exit 1
# The word split below must not expand a glob in an argument.
set -f
# shellcheck disable=SC2086 # the unit's arguments hold no space
set -- ${argv/ serve / check }
set +f
# The probe runs as a transient unit with the unit's user, group and supplementary groups, which is what reaches the
# sockets; it copies none of the unit's hardening (no sandbox, no syscall filter). That is acceptable for one run of
# `check`, which writes nothing: the same binary runs, as the same user, in a unit that has less restriction.
exec systemd-run --pipe --wait --collect --quiet \
	-p "User=$(systemctl show -p User --value "$u")" -p "Group=$(systemctl show -p Group --value "$u")" \
	-p "SupplementaryGroups=$(systemctl show -p SupplementaryGroups --value "$u")" "$@" ${extra:+"$extra"}
REMOTE
}

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
case "$mode" in
deploy)
	if [ -n "$dry" ]; then
		# Nothing is read from the boards: one stage, of the driver the run names (software if none).
		stage "$tmp/stage"
		if [ -d "$tmp/stage/files/card" ]; then
			for b in "${boards[@]}"; do card_named "$b" || exit 2; done
		fi
		[ "${#boards[@]}" -lt 2 ] || echo "dry run: the key driver of the boards is not read, so the one-board-at-a-time rule is not checked" >&2
		echo "plan: $(wc -l <"$tmp/stage/plan.tsv") units, in this order:"
		sed 's/^/  /' "$tmp/stage/plan.tsv" | cut -f1
		echo "dry run: staged files"
		(cd "$tmp/stage" && find files -type f | sort | sed 's/^/  /')
		if [ -f "$tmp/stage/files/systemd/sluis-key@.service" ]; then
			echo "key@ unit requires: $(grep -E '^Requires=sluis-drv-key-' "$tmp/stage/files/systemd/sluis-key@.service" | tr '\n' ' ')"
		fi
		if [ -f "$tmp/stage/files/systemd/sluis-exporter@.service" ]; then
			echo "exporter@ unit requires: $(grep -E '^Requires=sluis-drv-exporter-' "$tmp/stage/files/systemd/sluis-exporter@.service" | tr '\n' ' ')"
		fi
		echo "dry run: the audit logs of the boards are not read, so their names are not chosen"
		exit 0
	fi
	# The key driver of each board now, and the one it gets: SLUIS_BOARDS_KEY_DRIVER for every board, or, when it is unset, the
	# one it runs (a board with nothing deployed yet gets software). A switch changes a board's wrapping key, and only a node that
	# still holds an old one can wrap the data keys for the new one (see the header): one board at a time, and the next only
	# after `check` passed for the last.
	declare -A cur drv bkp
	switching=()
	for b in "${boards[@]}"; do
		bkp[$b]=$bkp_set
		[ -n "$bkp_set" ] || bkp[$b]=$(board_backup_driver "$b") || exit 1
		cur[$b]=$(board_key_driver "$b") || exit 1
		if [ -n "$keydrv_set" ]; then
			drv[$b]=$keydrv_set
		elif [ "${cur[$b]}" = none ]; then
			drv[$b]=software
		else
			drv[$b]=${cur[$b]}
		fi
		if [ "${cur[$b]}" != none ] && [ "${cur[$b]}" != "${drv[$b]}" ]; then switching+=("$b"); fi
	done
	if [ "${#switching[@]}" -gt 0 ]; then
		if [ -z "${SLUIS_BOARDS_NO_DATA_KEYS:-}" ]; then
			if [ "${#switching[@]}" -gt 1 ]; then
				echo "boards: this run switches the key driver of ${#switching[@]} boards (${switching[*]}). Switch one board at a time:" >&2
				echo "boards: a data key is wrapped only to the keys of the KeyPlan, and with every board on a new key no node holds an old one to wrap for the new (see the header)." >&2
				echo "boards: set SLUIS_BOARDS_NO_DATA_KEYS=1 only for a first deploy where no actor has made a data key yet." >&2
				exit 2
			fi
			if other=$(pending_has_other "${switching[@]}"); then
				echo "boards: the board '$other' switched its key driver and has not been verified: run 'just boards-key-check' for it (SLUIS_BOARDS=$other) before another board switches." >&2
				exit 2
			fi
		else
			# The override says no data key exists. Ask each switching board's own store (read only) and refuse if one does.
			for b in "${switching[@]}"; do
				n=$(board_data_keys "$b") || { echo "boards: cannot read the data keys of the board '$b'; SLUIS_BOARDS_NO_DATA_KEYS is not taken on trust" >&2; exit 1; }
				if [ "$n" != 0 ]; then
					echo "boards: SLUIS_BOARDS_NO_DATA_KEYS is set, but the store of '$b' holds $n DataKeyWrap items: this is not a first deploy. Switch one board at a time (see the header)." >&2
					exit 2
				fi
			done
		fi
	fi
	# One stage for each pair of drivers that a board gets.
	for b in "${boards[@]}"; do
		keydrv=${drv[$b]}
		bkpdrv=${bkp[$b]}
		[ -d "$tmp/stage-$keydrv-$bkpdrv" ] || stage "$tmp/stage-$keydrv-$bkpdrv"
	done
	for b in "${boards[@]}"; do
		if [ "${drv[$b]}" = yubikey-piv ]; then card_named "$b" || exit 2; fi
		if [ "${bkp[$b]}" = s3 ]; then
			board_has_s3_files "$b" || exit 2
			log_copy_place "$b" || exit 2
		fi
	done
	# The name of each board's audit log, decided for every board before anything is written to any.
	if [ -f "$seed/config/audit-log.jws" ]; then
		for b in "${boards[@]}"; do
			log_name_choose "$b" || exit 1
			# A name that a board has is recorded at once, so that it counts even when this run fails later.
			[ -z "${log_kept[$b]:-}" ] || log_name_record "$b"
		done
	fi
	first=$tmp/stage-${drv[${boards[0]}]}-${bkp[${boards[0]}]}
	echo "plan: $(wc -l <"$first/plan.tsv") units, in this order:"
	sed 's/^/  /' "$first/plan.tsv" | cut -f1
	# A switching board is first checked (remote.sh preflight: what its image must carry, and that its pinned uids and gids are
	# free or already its own), which writes nothing, so a board the deploy would refuse is never left marked. Then it is marked
	# pending before anything is changed on it, on the board and in the cache. If the check fails or the mark cannot be made,
	# nothing is deployed.
	for b in "${switching[@]}"; do
		run_on "$b" preflight "$tmp/stage-${drv[$b]}-${bkp[$b]}" || { echo "boards: the board '$b' failed the checks before its switch; it is not marked pending and nothing was deployed" >&2; exit 1; }
	done
	for b in "${switching[@]}"; do
		board_marker_set "$b" || { echo "boards: cannot mark the board '$b' as pending; nothing was deployed" >&2; exit 1; }
		mkdir -p "$state"
		grep -qxF "$b" "$pending_file" 2>/dev/null || printf '%s\n' "$b" >>"$pending_file"
	done
	rc=0
	locked=()
	for b in "${boards[@]}"; do
		echo "== board $b: deploy (key driver ${drv[$b]})"
		brc=0
		: >"$tmp/deploy-$b.out"
		run_on_log=$tmp/deploy-$b.out run_on "$b" deploy "$tmp/stage-${drv[$b]}-${bkp[$b]}" || brc=$?
		# The outcome "locked" (remote.sh, settle_units): every unit is as it should be except key@, which waits for the card's
		# PIN. The line that remote.sh prints says it; the status 10 is only the second check, so a locked board is neither
		# a status that was lost on the way nor a 10 that something else exited with. A deploy that exits 0 and prints no
		# state line did not wait for its units, and is a failure too.
		state_line=$(sed -n 's/^SLUIS-BOARD-STATE: //p' "$tmp/deploy-$b.out" | tail -n 1)
		case "$brc:$state_line" in
		0:ok) ;;
		0:locked | 10:locked) locked+=("$b") ;;
		*) echo "board $b: deploy FAILED" >&2; rc=1 ;;
		esac
		case "$brc:$state_line" in
		0:ok | 0:locked | 10:locked)
			[ -z "${log_id[$b]:-}" ] || log_name_record "$b"
			[ -z "${copy_place[$b]:-}" ] || log_copy_record "$b"
			;;
		esac
		case " ${switching[*]:-} " in
		*" $b "*) echo "board $b: switched to ${drv[$b]} (pending verification, whatever the deploy said); now: unlock it if needed, 'boards-recipients' with SLUIS_BOARDS_RECIPIENTS_SWITCHED=1, prepare, deploy, then 'boards-key-check'" ;;
		esac
	done
	for b in ${locked[@]+"${locked[@]}"}; do
		echo "board $b: deployed, LOCKED: the card driver is up and holds no PIN, so key@ cannot sign or open a key yet, and the units that need it wait and restart, backing off to 30 s, without a limit until it is given. This is not a failure and the exit status stays 0 for it; give the PIN: SLUIS_BOARDS=$b just boards-unlock. (A peer that already holds the new KeyPlan would release it by itself; the first board of a new KeyPlan has no such peer.)"
	done
	# The denials of the policy since boot, on a board where SELinux is enforcing: a sluis or rqlite path or domain in one fails the run.
	bare_stage "$tmp/stage-avc"
	for b in "${boards[@]}"; do
		echo "== board $b: AVC since boot"
		run_on "$b" avc "$tmp/stage-avc" || { echo "board $b: the AVC check FAILED" >&2; rc=1; }
	done
	exit "$rc"
	;;
unlock)
	# The PIN of the card goes from standard input of this script to standard input of `sluis node unlock` on the board, through the
	# ssh session, and nowhere else: not an argument (a process list shows arguments), not an environment variable, not a line of
	# output. A terminal is asked without echo.
	# Tracing is turned off before anything touches the PIN: `bash -x`, or SHELLOPTS=xtrace in the environment, would print the
	# command that carries it (set +x also drops xtrace from SHELLOPTS, which is read-only and cannot be unset). The trace itself
	# is not shown (the redirection of the braces), and the file descriptor a trace may go to is dropped.
	# set +a: SHELLOPTS=allexport would otherwise export the variable the PIN is read into.
	{ set +x; } 2>/dev/null
	set +a
	unset BASH_XTRACEFD
	if [ "${#boards[@]}" -ne 1 ]; then
		echo "unlock: SLUIS_BOARDS must name exactly one board" >&2
		exit 2
	fi
	b=${boards[0]}
	# The ssh that carries the PIN: no terminal (the remote line discipline would echo the PIN back to this terminal), and no
	# connection whose host key is not checked (the PIN would go to whoever answers).
	ssh_secret_options_ok || exit 2
	if [ -n "$dry" ]; then
		echo "dry run: would give a PIN read from standard input to the card driver of $b"
		exit 0
	fi
	node=$(board_ssh_n "$b" uname -n) || { echo "unlock: cannot reach the board '$b'" >&2; exit 1; }
	[[ "$node" =~ ^[A-Za-z0-9][A-Za-z0-9.-]*$ ]] || { echo "unlock: the board '$b' gave an unusable host name" >&2; exit 1; }
	board_ssh_n "$b" "sudo -n test -x /usr/bin/sluis" || { echo "unlock: $b has no /usr/bin/sluis: run 'just build-arm64' and 'just boards-deploy' first" >&2; exit 1; }
	unlock_cmd="sudo -n /usr/bin/sluis node unlock $node --boundary $boundary"
	rc=0
	if [ -t 0 ]; then
		IFS= read -rsp "PIN of the card of $node: " pin
		echo >&2
		# printf is a builtin: the PIN is never in the argument list of a process, and pin is not exported.
		printf '%s\n' "$pin" | board_ssh_secret "$b" "$unlock_cmd" || rc=$?
		pin=""
	else
		board_ssh_secret "$b" "$unlock_cmd" || rc=$?
	fi
	[ "$rc" = 0 ] || exit "$rc"
	# What the unlock did, from the card driver itself and not from the word of the command: the lock state of the board, and the
	# units that systemd gave up on (a board still on units of an earlier deploy: they had a start limit, and a unit that waited
	# for the PIN past it is "failed" and is not started again by the unlock; the units of this deploy have none). Nothing here
	# reads or prints a PIN.
	status_cmd="sudo -n /usr/bin/sluis node status $node --boundary $boundary"
	if ! after=$(board_ssh_n "$b" "$status_cmd"); then
		echo "unlock: the PIN was accepted, but the board '$b' could not be asked for its lock state" >&2
		exit 1
	fi
	after=$(printf '%s\n' "$after" | tail -n 1) # a log line of the CLI may come before its answer
	case "$after" in
	"node $node is unlocked") echo "board $b: unlocked" ;;
	*) echo "board $b: still LOCKED after the unlock ($after)" >&2; exit 1 ;;
	esac
	failed_units=$(board_ssh_n "$b" "systemctl list-units --failed --no-legend --plain 'sluis-*'" | awk '{print $1}') || failed_units=""
	for u in $failed_units; do
		[[ "$u" =~ ^sluis-[a-z0-9-]+@$boundary\.(service|socket)$ ]] || continue
		echo "board $b: unit $u is FAILED (systemd gave up on it): sudo systemctl reset-failed $u && sudo systemctl start $u, or deploy again; a deploy of this version leaves no unit with a start limit" >&2
		rc=1
	done
	# A unit that waited for the PIN restarts on its own and comes up, but one that loops for another reason never reaches
	# "failed" (no start limit), so "unlocked" says nothing about it: wait for every unit again (remote.sh settle), as the deploy does.
	# A unit that waited is in the back-off of its restarts (up to 30 s), so this takes up to 90 s.
	bare_stage "$tmp/settle"
	settle_rc=0
	: >"$tmp/settle.out"
	run_on_log=$tmp/settle.out run_on "$b" settle "$tmp/settle" || settle_rc=$?
	settle_state=$(sed -n 's/^SLUIS-BOARD-STATE: //p' "$tmp/settle.out" | tail -n 1)
	case "$settle_rc:$settle_state" in
	0:ok) echo "board $b: every unit is up" ;;
	*) echo "board $b: the units did not settle after the unlock (state '${settle_state:-none}'): see the lines above; a unit that restarts again and again is not failed in systemd's eyes" >&2; rc=1 ;;
	esac
	exit "$rc"
	;;
recipients | check)
	# recipients: the wrapping key id and the pair of each board, from the `check` command of its key@. Every board must give both. The
	# file is written only then, and only if it drops no board that the file already holds, unless the run says that a board
	# switched its key driver (SLUIS_BOARDS_RECIPIENTS_SWITCHED). check: key@'s own check on each board, printed as it is.
	state=${SLUIS_BOARDS_STATE:-.cache/boards}
	if [ -n "$dry" ]; then
		echo "dry run: would run key@'s check on ${boards[*]}"
		exit 0
	fi
	refuse_older_installation "$state" || exit 1
	if [ "$mode" = check ]; then
		rc=0
		for b in "${boards[@]}"; do
			echo "== board $b: key@ check"
			if ! out=$(key_check "$b" --wraps); then
				printf '%s\n' "$out"
				echo "board $b: key@'s check failed (a listed recipient has no key, a data key lacks a wrap, or key@ is not running)" >&2
				rc=1
				evidence_note "$b" "$out"
				continue
			fi
			printf '%s\n' "$out"
			if printf '%s\n' "$out" | grep -q '^pair listed: true'; then
				# Verified: a board that switched its key driver is no longer pending, on the board and in the cache.
				had=$(board_marker_get "$b" || true)
				if [ -n "$had" ] || { [ -s "$pending_file" ] && grep -qxF "$b" "$pending_file"; }; then
					board_marker_clear "$b" || { echo "board $b: cannot clear its mark" >&2; rc=1; continue; }
					if [ -s "$pending_file" ]; then
						grep -vxF "$b" "$pending_file" >"$tmp/pending.new" || true
						cat "$tmp/pending.new" >"$pending_file"
					fi
					echo "board $b: verified; the next board may switch"
				fi
			else
				echo "board $b: its pair is not in the KeyPlan yet" >&2
				rc=1
			fi
			evidence_note "$b" "$out"
		done
		evidence_report
		exit "$rc"
	fi
	switched=${SLUIS_BOARDS_RECIPIENTS_SWITCHED:-}
	if [ -n "$switched" ] && [ "${#boards[@]}" -ne 1 ]; then
		echo "recipients: SLUIS_BOARDS_RECIPIENTS_SWITCHED needs SLUIS_BOARDS to name exactly one board: the board that switched its key driver." >&2
		exit 2
	fi
	if [ -n "$switched" ] && other=$(pending_has_other "${boards[0]}"); then
		echo "recipients: the board '$other' switched its key driver and has not been verified ('just boards-key-check' with SLUIS_BOARDS=$other); another board does not switch before that." >&2
		exit 2
	fi
	: >"$tmp/ids"
	: >"$tmp/pairs"
	: >"$tmp/pairlines"
	rc=0
	: >"$tmp/slots"
	for b in "${boards[@]}"; do
		out=$(key_check "$b" || true)
		id=$(printf '%s\n' "$out" | sed -n 's/^wrapping key id: //p' | head -1)
		if ! [[ "$id" =~ ^[A-Za-z0-9_-]{43}$ ]]; then
			echo "board $b: key@'s check gave no wrapping key id; is sluis-key@dev running?" >&2
			rc=1
			continue
		fi
		echo "board $b: wrapping key id $id"
		printf '%s\n' "$id" >>"$tmp/ids"
		printf '%s=%s\n' "$b" "$id" >>"$tmp/pairs"
		# The board's public pair (ADR 0101), which key@ prints once it has made its file. A label is
		# printed for a person to compare with the board; nothing here takes one.
		public=$(printf '%s\n' "$out" | sed -n 's/^pair public key: //p' | head -1)
		if [ -n "$public" ]; then
			# 1,665 bytes are 2,220 characters of base64url without padding.
			if [ "${#public}" -ne 2220 ] || [[ ! "$public" =~ ^[A-Za-z0-9_-]+$ ]]; then
				echo "board $b: key@'s check gave a public pair that is not one" >&2
				rc=1
				continue
			fi
			label=$(printf '%s\n' "$out" | sed -n 's/^pair label: //p' | head -1)
			[[ ! "$label" =~ ^[a-z2-7]{52}$ ]] || echo "board $b: pair label $label"
			printf '%s=%s %s\n' "$b" "$id" "$public" >>"$tmp/pairlines"
		fi
		# The board's slot map entry (ADR 0006, "The slot plan"): its keys and the attestation of each card slot, one line
		# of JSON that names the node first. Its peers release its PIN only while the KeyPlan carries it.
		entry=$(printf '%s\n' "$out" | sed -n 's/^slot map: //p' | head -1)
		if [[ "$entry" != '{"node":"'* ]]; then
			echo "board $b: key@'s check gave no slot map entry" >&2
			rc=1
			continue
		fi
		printf '%s\n' "$entry" >>"$tmp/slots"
	done
	[ "$rc" = 0 ] || exit "$rc"
	# The slot map: the entries of this run replace those of the same nodes; the other nodes' entries stay.
	node_of() { sed -n 's/^{"node":"\([^"]*\)".*/\1/p'; }
	{
		echo "# the slot map entries of the boards (boards.sh recipients), one JSON object per line"
		if [ -s "$state/slot-map" ]; then
			while IFS= read -r l; do
				n=$(printf '%s\n' "$l" | node_of)
				[ -n "$n" ] || continue
				grep -q "^{\"node\":\"$n\"" "$tmp/slots" || printf '%s\n' "$l"
			done < <(grep '^{' "$state/slot-map")
		fi
		cat "$tmp/slots"
	} >"$tmp/slot-map.new"
	sort -u "$tmp/ids" >"$tmp/ids.sorted"
	boards_file=$state/recipients.boards # board=id, the id each board gave last time
	if [ -s "$state/recipients" ]; then
		grep '^[^#[:space:]]' "$state/recipients" | sort -u >"$tmp/ids.old" || true
	else
		: >"$tmp/ids.old"
	fi
	if [ -n "$switched" ]; then
		old=""
		if [ -s "$boards_file" ]; then old=$(sed -n "s|^${boards[0]}=||p" "$boards_file" | head -1); fi
		if ! [[ "$old" =~ ^[A-Za-z0-9_-]{43}$ ]]; then
			echo "recipients: no record of the id that ${boards[0]} gave before ($boards_file), so the id to replace is not known." >&2
			echo "recipients: nothing was written. Name every board once with SLUIS_BOARDS_RECIPIENTS_REPLACE=1 to record them." >&2
			exit 1
		fi
		if ! grep -qxF "$old" "$tmp/ids.old"; then
			echo "recipients: warning: the id $old that ${boards[0]} gave before is not in $state/recipients (edited by hand, or replaced already); the new id is added and nothing is removed." >&2
		fi
		echo "recipients: ${boards[0]} switched its key driver: its id $old is replaced, every other id is kept"
		{ grep -vxF "$old" "$tmp/ids.old" || true; cat "$tmp/ids.sorted"; } | sort -u >"$tmp/ids.new"
	else
		if [ -n "$(comm -23 "$tmp/ids.old" "$tmp/ids.sorted")" ] && [ -z "${SLUIS_BOARDS_RECIPIENTS_REPLACE:-}" ]; then
			echo "recipients: $state/recipients holds $(comm -23 "$tmp/ids.old" "$tmp/ids.sorted" | wc -l) id(s) that no board in SLUIS_BOARDS gave now (a board left out, or a key that was replaced)." >&2
			echo "recipients: nothing was written. Name every board in SLUIS_BOARDS, or, for a board that switched its key driver, set SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 and name that board alone, or set SLUIS_BOARDS_RECIPIENTS_REPLACE=1 to replace the file." >&2
			exit 1
		fi
		cp "$tmp/ids.sorted" "$tmp/ids.new"
	fi
	# The record of which board gave which id: the boards of this run replace their lines, the others stay.
	{
		if [ -s "$boards_file" ]; then
			while IFS='=' read -r bn _; do
				grep -q "^${bn}=" "$tmp/pairs" || grep "^${bn}=" "$boards_file"
			done < <(grep '^[^#[:space:]]' "$boards_file")
		fi
		cat "$tmp/pairs"
	} >"$tmp/boards.new"
	# The pairs, one line for each board: the boards of this run replace theirs, and a board of this run that gave none loses it.
	{
		if [ -s "$state/pairs" ]; then
			awk -v run="${boards[*]}" 'BEGIN { n = split(run, a, " "); for (i = 1; i <= n; i++) skip[a[i]] = 1 }
				$0 !~ /^#/ { b = $1; sub(/=.*/, "", b); if (!(b in skip)) print }' "$state/pairs"
		fi
		cat "$tmp/pairlines"
	} >"$tmp/pairlines.new"
	# The KeyPlan lists a pair for every board of the installation, not only for those of this run, or nothing is written.
	unpaired=$(missing_pairs "$tmp/ids.new" "$tmp/boards.new" "$tmp/pairlines.new")
	if [ -n "$unpaired" ]; then
		echo "recipients: the KeyPlan lists the pair of every board of the installation, and there is none for:" >&2
		printf '%s\n' "$unpaired" | sed 's/^/recipients:   /' >&2
		echo "recipients: nothing was written. Name that board in SLUIS_BOARDS once key@'s check prints 'pair public key:' there (its key@ must have run)." >&2
		exit 1
	fi
	mkdir -p "$state"
	{ echo "# the wrapping keys of the boards (boards.sh recipients)"; cat "$tmp/ids.new"; } >"$state/recipients"
	{ echo "# the id each board gave last time (boards.sh recipients)"; sort "$tmp/boards.new"; } >"$boards_file"
	{ echo "# the public pair of each board, after its id (boards.sh recipients)"; sort "$tmp/pairlines.new"; } >"$state/pairs"
	cp "$tmp/slot-map.new" "$state/slot-map"
	printf 'pair\n' >"$state/key-form"
	echo "recipients: $(wc -l <"$tmp/ids.new") ids in $state/recipients, each with its pair, and $(grep -c '^{' "$state/slot-map") slot map entries in $state/slot-map; run 'just boards-prepare' and 'just boards-deploy' to list them"
	;;
undeploy | status | avc)
	bare_stage "$tmp"
	if [ -n "$dry" ]; then
		echo "dry run: would run remote.sh $mode on ${boards[*]}"
		exit 0
	fi
	rc=0
	for b in "${boards[@]}"; do
		echo "== board $b: $mode"
		if [ "$mode" = status ]; then
			# The output goes on to the terminal and into a file, which is read for the line "SLUIS-BOARD-LOCK: ..." of remote.sh.
			run_on_log=$tmp/status-$b.out
		else
			run_on_log=""
		fi
		run_on "$b" "$mode" "$tmp" || { echo "board $b: $mode FAILED" >&2; rc=1; }
		if [ "$mode" = status ]; then
			# One line for each board, from the card driver itself: locked or unlocked (a board without the card driver has no PIN).
			case "$(sed -n 's/^SLUIS-BOARD-LOCK: //p' "$tmp/status-$b.out" | tail -n 1)" in
			locked) echo "board $b: locked (the card driver holds no PIN; give it: SLUIS_BOARDS=$b just boards-unlock)" ;;
			unlocked) echo "board $b: unlocked" ;;
			none) echo "board $b: unlocked (no card driver, so no PIN)" ;;
			*) echo "board $b: lock state UNKNOWN (the card driver could not be asked)" >&2; rc=1 ;;
			esac
		fi
		run_on_log=""
		# rqlite is the engine the units use and is installed by rqlite.sh, not by deploy: it follows the units, in both directions.
		case "$mode" in
		undeploy) run_on "$b" rqlite-undeploy "$tmp" || { echo "board $b: rqlite-undeploy FAILED" >&2; rc=1; } ;;
		status)
			if run_on "$b" rqlite-status "$tmp"; then
				if ! rqlite_valid_ipv4 "$b"; then
					echo "rqlite: readiness NOT checked: '$b' is not an IPv4 address (boards-rqlite takes addresses, and a node is dialled by its address)" >&2
					rc=1
				elif ! rqlite_need_jq; then
					rc=1
				elif why=$(rqlite_node_ready "$b" "$b" "$rqlite_port" "$(rqlite_node_id "$b" "$rqlite_raft_port")" "$rqlite_raft_port" 2>&1); then
					echo "rqlite: ready; $(rqlite_cluster_line "$b" "$b" "$rqlite_port" || echo 'cluster unknown')"
					if n=$(rqlite_node_count "$b" "$b" "$rqlite_port") && [ "$n" != "${#boards[@]}" ]; then
						echo "rqlite: this node sees $n node(s) in /nodes; the run names ${#boards[@]} board(s) (a run of fewer boards than the cluster is expected to differ)"
					fi
				else
					echo "rqlite: NOT ready: $why" >&2
					rc=1
				fi
			else
				echo "board $b: rqlite is not running" >&2
				rc=1
			fi
			# The peer-only firewall of rqlite (firewall.sh): the rules must be loaded and kept. A board without them answers on
			# 4001 and 4002 to whoever reaches it, so absent is a failure here as an rqlite that is not ready is.
			run_on_log=$tmp/firewall-$b.out
			run_on "$b" firewall-status "$tmp" || true
			run_on_log=""
			fw_state=$(sed -n "s/^${firewall_state_prefix}//p" "$tmp/firewall-$b.out" | tail -n 1)
			case "$fw_state" in
			ok) echo "board $b: rqlite firewall present and kept" ;;
			unconfirmed) echo "board $b: rqlite firewall UNCONFIRMED: loaded, not kept; the dead-man timer takes it back (just boards-firewall-confirm)" >&2; rc=1 ;;
			absent) echo "board $b: rqlite firewall ABSENT: ports 4001 and 4002 answer to anyone who reaches the board (just boards-firewall)" >&2; rc=1 ;;
			broken) echo "board $b: rqlite firewall BROKEN: the rules, the unit and the file disagree (see above)" >&2; rc=1 ;;
			*) echo "board $b: rqlite firewall state UNKNOWN (the board could not be asked)" >&2; rc=1 ;;
			esac
			if [ -n "$fw_state" ] && [ "$fw_state" != absent ]; then
				fw_have=$(sed -n "s/^${firewall_raft_prefix}//p" "$tmp/firewall-$b.out" | tail -n 1)
				fw_want=$(firewall_allowed "${SLUIS_FIREWALL_ADMIN_HOST:-}" "${boards[@]}" | paste -sd' ' -)
				fw_have_http=$(sed -n "s/^${firewall_http_prefix}//p" "$tmp/firewall-$b.out" | tail -n 1)
				fw_want_http=${SLUIS_FIREWALL_ADMIN_HOST:-}
				# A table that admits other addresses than SLUIS_BOARDS and the administration host says so, and fails: a board that
				# joined, or an administration host that moved, is traffic the rules drop or admit by mistake. A run of fewer boards
				# than the cluster (SLUIS_BOARDS=<board>) differs on purpose and should not be read for the firewall.
				if [ "$fw_have" != "$fw_want" ] || [ "$fw_have_http" != "$fw_want_http" ]; then
					echo "board $b: rqlite firewall admits '$fw_have' on the Raft port and '$fw_have_http' on the client port; SLUIS_BOARDS and SLUIS_FIREWALL_ADMIN_HOST say '$fw_want' and '$fw_want_http' (boards-firewall again, with all the boards in SLUIS_BOARDS)" >&2
					rc=1
				fi
			fi
			;;
		esac
	done
	exit "$rc"
	;;
*)
	echo "usage: boards.sh deploy|undeploy|status|recipients|check|unlock|avc" >&2
	exit 2
	;;
esac

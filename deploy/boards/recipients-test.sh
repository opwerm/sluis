#!/usr/bin/env bash
# shellcheck disable=SC2015,SC2016 # `A && ok || fail` pairs report a check either way; single quotes hold the code of `bash -c`
# A test of `boards.sh recipients`, `check` and the one-board-at-a-time rule of `deploy`, against a stand-in for ssh: no board,
# no host. The stand-in answers like a board: key@'s check prints the wrapping key id the test gives that board, and
# systemctl is-enabled prints the key driver the test gives it. Run from the repository root: deploy/boards/recipients-test.sh
set -euo pipefail

root=$(git rev-parse --show-toplevel)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/bin" "$work/state" "$work/repo/deploy"
# The scripts run in a repository of their own, so that the dist they stage is this test's and not the workstation's.
cp -r "$root/deploy/boards" "$work/repo/deploy/boards"
git -C "$work/repo" init -q
cd "$work/repo"

# The fake of `timeout 15 bash -s -- IP PORT PATH`, the board side of rqlite_get: it keeps the path as the shell of the board gave it
# and answers like the node of that board. KEYSFAIL_<board> makes the answer a 503.
cat >"$work/bin/timeout" <<'STUB'
#!/usr/bin/env bash
[ "$1" = 15 ] && [ "$2" = bash ] && [ "$3" = -s ] && [ "$4" = -- ] && [ "$#" = 7 ] || { echo "timeout: unexpected arguments: $*" >&2; exit 2; }
board=$5
key=${board//./_}
mkdir -p "$STUB_LOG"
printf '%s\n' "$7" >"$STUB_LOG/query.path"
n_var="KEYS_$key"
fail_var="KEYSFAIL_$key"
status="200 OK"
[ -z "${!fail_var:-}" ] || status="503 Service Unavailable"
body="{\"results\":[{\"columns\":[\"count(*)\"],\"types\":[\"integer\"],\"values\":[[${!n_var:-0}]]}]}"
[ "${KEYS_NOTABLE:-}" != "$board" ] || body='{"results":[{"error":"no such table: durable_items"}]}'
[ "${KEYS_GARBAGE:-}" != "$board" ] || body='{"results":[{}]}'
printf 'HTTP/1.0 %s\r\nContent-Type: application/json\r\n\r\n%s' "$status" "$body"
STUB
chmod +x "$work/bin/timeout"

# The stand-in ssh. The last argument is the command (or "sudo -n bash -s -- FLAG" with the script on standard input). It answers like a
# board with systemd 249 (Ubuntu 22.04): in particular `systemctl is-enabled A B` stops at the first unit that does not exist
# and prints nothing for the rest, which is why boards.sh asks for each unit on its own.
cat >"$work/bin/ssh" <<'STUB'
#!/usr/bin/env bash
board=""
for a in "$@"; do case "$a" in "$SLUIS_BOARD_SSH_USER"@*) board=${a#*@} ;; esac; done
cmd="${*: -1}"
[ -z "${STUB_TRACE:-}" ] || printf "%s: %s\n" "$board" "$cmd" >>"$STUB_TRACE"
key=${board//./_}
drv_var="DRV_$key"
drv=${!drv_var:-none}

# What exists on this board: the card unit on a card board; the software unit on a software board; both on a board that was
# switched (the one it left is disabled); none before the first deploy.
unit_state() { # unit -> "LoadState UnitFileState"
	case "$drv" in
	masked) echo "masked masked"; return ;;
	error) echo "error "; return ;;
	broken) echo "loaded static"; return ;; # a switch that stopped half way: both units exist, neither is enabled (static: no link)
	esac
	case "$1:$drv" in
	*yubikey-piv*:yubikey-piv) echo "loaded enabled" ;;
	*yubikey-piv*:software | *yubikey-piv*:none) echo "not-found " ;;
	*key-software*:software) echo "loaded enabled" ;;
	*key-software*:yubikey-piv) echo "loaded static" ;; # no [Install] in the unit of a driver: without the link of the deploy it is static
	*) echo "not-found " ;;
	esac
}
systemctl() {
	case "$1" in
	show) # show -p LoadState|UnitFileState --value UNIT
		local st
		st=$(unit_state "${@: -1}")
		case "$3" in LoadState) echo "${st%% *}" ;; UnitFileState) echo "${st#* }" ;; esac
		;;
	is-enabled) # systemd 249: stop at the first unit that does not exist
		local u st
		for u in "${@:2}"; do
			st=$(unit_state "$u")
			if [ "${st%% *}" = not-found ]; then return 4; fi
			echo "${st#* }"
		done
		;;
	esac
}

# What ssh does: the shell of the board parses the command. A command that does not parse is status 2 there, as here.
bash -n -c "$cmd" 2>/dev/null || { echo "bash: syntax error in the command: $cmd" >&2; exit 2; }

ssh_var="SSHFAIL_$key"
[ -z "${!ssh_var:-}" ] || exit 255

mark="$STUB_LOG/$board.marker"
case "$cmd" in
*"remote.sh' preflight "*) fail_var="PREFLIGHTFAIL_$key"; [ -z "${!fail_var:-}" ] || exit 1 ;;
*remote.sh*)
	fail_var="DEPLOYFAIL_$key"
	[ -z "${!fail_var:-}" ] || exit 1
	# What remote.sh deploy ends with (settle_units): the line "SLUIS-BOARD-STATE: ok|locked|failed" and a status. DEPLOYLOCKED_<board>
	# is a board that is only locked (the line, and 10); DEPLOYLOCKRC_<board> changes the status; DEPLOYNOSTATE_<board> is a status
	# without the line (a 10 that something else exited with).
	# remote.sh status ends with the lock of the card, from the card driver: "SLUIS-BOARD-LOCK: locked|unlocked|none|unknown". LOCKSTATE_<board>
	# is what the driver of that board says (unlocked if not set).
	if [[ "$cmd" == *"remote.sh' status "* ]]; then
		lockst_var="LOCKSTATE_$key"
		echo "SLUIS-BOARD-LOCK: ${!lockst_var:-unlocked}"
	fi
	# remote.sh firewall-status: the rqlite firewall of the board (firewall.sh); boards.sh status prints one more line for it.
	if [[ "$cmd" == *"remote.sh' firewall-status "* ]]; then
		echo "SLUIS-FIREWALL: ok"
	fi
	if [[ "$cmd" == *"remote.sh' deploy "* ]]; then
		lock_var="DEPLOYLOCKED_$key"
		rc_var="DEPLOYLOCKRC_$key"
		nostate_var="DEPLOYNOSTATE_$key"
		if [ -n "${!lock_var:-}" ]; then echo "unit sluis-key@dev.service locked: stand-in"; echo "SLUIS-BOARD-STATE: locked"; exit "${!rc_var:-10}"; fi
		if [ -n "${!nostate_var:-}" ]; then exit "${!nostate_var}"; fi
		echo "SLUIS-BOARD-STATE: ok"
	fi
	;;
*"date -u"*switch-pending*) mkdir -p "$STUB_LOG"; date -u +%FT%TZ >"$mark" ;;
*"rm -f"*switch-pending*) rm -f "$mark" ;;
*switch-pending*cat*) if [ -e "$mark" ]; then cat "$mark"; fi ;;
"sudo -n bash -s -- " | "sudo -n bash -s -- --wraps") # key_check, without and with the look at every wrap
	cat >/dev/null
	id_var="ID_$key"
	[ -n "${!id_var:-}" ] || exit 1
	echo "wrapping key id: ${!id_var}"
	echo "wrapping key listed: ${LISTED:-true}"
	pair_var="PAIR_$key"
	if [ -n "${!pair_var:-}" ]; then
		echo "pair public key: ${!pair_var}"
		echo "pair label: $(printf '%052d' 7 | tr 0-9 a-j)"
		echo "pair listed: ${PAIRLISTED:-true}"
	else
		echo "pair: none yet"
	fi
	echo "slot map: {\"node\":\"$board\",\"slots\":[{\"slot\":\"9d\",\"purpose\":\"wrapping\",\"public_key\":\"${!id_var}\"}]}"
	;;
*systemctl*) eval "$cmd" ;;
*db/query*)
	# The count is read by rqlite_get (bash and /dev/tcp on the board): the shell of the board runs the joined command, and the
	# fake timeout (above) answers with an HTTP response.
	bash -c "$cmd" </dev/null
	;;
tar\ -xf*) mkdir -p "$STUB_LOG"; tar -tf - >>"$STUB_LOG/$board.files" ;;
*) exit 0 ;;
esac
STUB
chmod +x "$work/bin/ssh"

mkid() { printf '%043d' "$1" | tr 0-9 A-J; } # a 43-character id from a number
export PATH="$work/bin:$PATH" STUB_LOG="$work/log"
export SLUIS_BOARD_SSH_USER=nobody SLUIS_BOARDS_STATE="$work/state"
fail=0
check() { # description, command...
	local d=$1
	shift
	if "$@" >"$work/out" 2>&1; then echo "ok   $d"; else echo "FAIL $d"; sed 's/^/     /' "$work/out"; fail=1; fi
}
refuses() { # description, command...
	local d=$1
	shift
	if "$@" >"$work/out" 2>&1; then echo "FAIL $d: it succeeded"; sed 's/^/     /' "$work/out"; fail=1; else echo "ok   $d"; fi
}
want() { printf '%s\n' "$@" | sort | tr '\n' ' '; }
ids() { grep '^[^#[:space:]]' "$work/state/recipients" | sort | tr '\n' ' '; }

ID_a_test=$(mkid 1) ID_b_test=$(mkid 2) ID_c_test=$(mkid 3)
export ID_a_test ID_b_test ID_c_test
export SLUIS_BOARDS="a.test b.test c.test"
check "three boards give three ids" deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 2)" "$(mkid 3)")" ] || { echo "FAIL the file holds: $(ids)"; fail=1; }
grep -q "^b.test=$(mkid 2)$" "$work/state/recipients.boards" || { echo "FAIL the record of b.test is missing"; fail=1; }

# b switches its key driver: a new id.
ID_b_test=$(mkid 22)
export ID_b_test
export SLUIS_BOARDS="b.test"
refuses "a board whose id changed is refused without the switch mode" deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 2)" "$(mkid 3)")" ] || { echo "FAIL the refusal changed the file: $(ids)"; fail=1; }
check "the switch mode replaces the id of that board alone" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 22)" "$(mkid 3)")" ] || { echo "FAIL after the switch the file holds: $(ids)"; fail=1; }
if ! grep -q "^b.test=$(mkid 22)$" "$work/state/recipients.boards" || ! grep -q "^a.test=$(mkid 1)$" "$work/state/recipients.boards"; then echo "FAIL the record: $(cat "$work/state/recipients.boards")"; fail=1; fi
# The slot map: the run of b alone replaced b's entry and kept the others'.
if [ "$(grep -c '^{' "$work/state/slot-map")" != 3 ] || ! grep -q "^{\"node\":\"b.test\".*$(mkid 22)" "$work/state/slot-map" ||
	! grep -q "^{\"node\":\"a.test\".*$(mkid 1)" "$work/state/slot-map" || grep -q "$(mkid 2)\"" "$work/state/slot-map"; then
	echo "FAIL the slot map: $(cat "$work/state/slot-map")"
	fail=1
fi

# Rollback: b comes back with its software id.
ID_b_test=$(mkid 2)
export ID_b_test
check "the rollback replaces the card's id with the software id" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 2)" "$(mkid 3)")" ] || { echo "FAIL after the rollback the file holds: $(ids)"; fail=1; }

# The recorded old id is not in the file (edited by hand): a warning, and the new id is added.
grep -vxF "$(mkid 2)" "$work/state/recipients" >"$work/state/recipients.edit" && cp "$work/state/recipients.edit" "$work/state/recipients"
SLUIS_BOARDS="b.test" check "the switch mode warns when the recorded old id is not in the file" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 ./deploy/boards/boards.sh recipients
grep -q "warning: the id .* is not in" "$work/out" || { echo "FAIL no warning: $(cat "$work/out")"; fail=1; }

export SLUIS_BOARDS="a.test b.test"
refuses "the switch mode names exactly one board" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 deploy/boards/boards.sh recipients
export SLUIS_BOARDS="d.test"
ID_d_test=$(mkid 4)
export ID_d_test
refuses "the switch mode needs a record of the board's last id" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 deploy/boards/boards.sh recipients

export SLUIS_BOARDS="a.test"
LISTED=false refuses "check fails while the board's key is not in the KeyPlan" deploy/boards/boards.sh check
check "check passes when it is" deploy/boards/boards.sh check

# The stand-in is systemd 249: is-enabled with two units stops at the first one that does not exist.
DRV_a_test=software SLUIS_BOARD_SSH_USER=u bash -c 'ssh u@a.test "systemctl is-enabled sluis-drv-key-yubikey-piv@dev.service sluis-drv-key-software@dev.service"' >"$work/out" 2>&1 || true
[ ! -s "$work/out" ] || { echo "FAIL the stand-in is not systemd 249: $(cat "$work/out")"; fail=1; }

# deploy: one board at a time. The dist holds the executables of both variants (empty files: the stand-in copies nothing).
mkdir -p dist/arm64/actors dist/arm64/drivers/key
for f in actors/key drivers/key/software drivers/key/yubikey-piv; do printf '#!/bin/sh\n' >"dist/arm64/$f"; done
export SLUIS_BOARDS="a.test b.test c.test" SLUIS_BOARD_CARD_SERIALS="a.test=1 b.test=2 c.test=3"
export SLUIS_BOARDS_KEY_DRIVER=yubikey-piv
export DRV_a_test=software DRV_b_test=software DRV_c_test=software
refuses "three software boards switching to the card at once are refused" ./deploy/boards/boards.sh deploy
grep -q "switches the key driver of 3 boards" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
[ ! -e "$work/state/switch-pending" ] || { echo "FAIL a refused run marked a board pending"; fail=1; }

SLUIS_BOARDS_NO_DATA_KEYS=1 KEYS_b_test=3 refuses "the first-deploy override is refused when a store holds data keys" ./deploy/boards/boards.sh deploy
grep -q "holds 3 DataKeyWrap items" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
check "the first-deploy override passes when no store holds a data key" env SLUIS_BOARDS_NO_DATA_KEYS=1 ./deploy/boards/boards.sh deploy
# The count is read without curl (rqlite_get: bash and /dev/tcp on the board), and an unreadable count still refuses.
: >"$work/trace"
STUB_TRACE="$work/trace" SLUIS_BOARDS_NO_DATA_KEYS=1 KEYS_b_test=3 refuses "the count is read" ./deploy/boards/boards.sh deploy
check "the count is read by the /dev/tcp reader, never by curl" bash -c 'grep -q "/db/query?q=SELECT%20count" "$1" && ! grep -q curl "$1"' _ "$work/trace"
# The path has count(*) and % in it: it reaches the shell of the board in one piece (the stand-in ssh parses the command like a shell).
check "the query path with count(*) and % arrives on the board as it is" test "$(cat "$STUB_LOG/query.path")" = '/db/query?q=SELECT%20count(*)%20FROM%20durable_items%20WHERE%20key%20LIKE%20%27%25/data-key-wrap/%25%27'
SLUIS_BOARDS_NO_DATA_KEYS=1 KEYSFAIL_b_test=1 refuses "an answer that is not a 200 refuses the override" ./deploy/boards/boards.sh deploy
grep -q "cannot read the data keys of the board 'b.test'" "$work/out" || { echo "FAIL the refusal for an unreadable count does not say so: $(cat "$work/out")"; fail=1; }
SLUIS_BOARDS_NO_DATA_KEYS=1 KEYS_GARBAGE=b.test refuses "an answer without a count refuses the override" ./deploy/boards/boards.sh deploy
check "a store whose table does not exist yet holds none" env SLUIS_BOARDS_NO_DATA_KEYS=1 KEYS_NOTABLE=b.test ./deploy/boards/boards.sh deploy
rm -f "$work/state/switch-pending"

# One board switches; the others are not named.
export SLUIS_BOARDS="a.test" DRV_a_test=software
check "one board switching is not refused" ./deploy/boards/boards.sh deploy
[ "$(cat "$work/state/switch-pending" 2>/dev/null)" = "a.test" ] || { echo "FAIL the switched board is not pending: $(cat "$work/state/switch-pending" 2>/dev/null)"; fail=1; }
export DRV_a_test=yubikey-piv SLUIS_BOARDS="b.test" DRV_b_test=software
refuses "a second board does not switch while the first is not verified" ./deploy/boards/boards.sh deploy
grep -q "has not been verified" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
SLUIS_BOARDS="b.test" refuses "nor does its id replace another's while one is pending" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 ./deploy/boards/boards.sh recipients
grep -q "has not been verified" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
SLUIS_BOARDS="a.test" LISTED=false refuses "check keeps the board pending while its key is not listed" ./deploy/boards/boards.sh check
[ -s "$work/state/switch-pending" ] || { echo "FAIL check cleared a board whose key is not listed"; fail=1; }
SLUIS_BOARDS="a.test" check "check passes for the switched board" ./deploy/boards/boards.sh check
[ ! -s "$work/state/switch-pending" ] || { echo "FAIL the board is still pending after a passing check"; fail=1; }
SLUIS_BOARDS="b.test" check "then the next board may switch" ./deploy/boards/boards.sh deploy

# The mark is on the board, and a lost checkout of the operator does not fail the guard open.
rm -f "$work/state/switch-pending"; rm -rf "$work/log"
export SLUIS_BOARDS="a.test" DRV_a_test=software DRV_b_test=software SLUIS_BOARDS_KEY_DRIVER=yubikey-piv
check "a switch marks its board" ./deploy/boards/boards.sh deploy
[ -s "$work/log/a.test.marker" ] || { echo "FAIL the mark is not on the board"; fail=1; }
rm -f "$work/state/switch-pending" # the operator's checkout is gone
export DRV_a_test=yubikey-piv SLUIS_BOARDS="a.test b.test"
refuses "the mark on the board stops a second switch when the cache is lost" ./deploy/boards/boards.sh deploy
grep -q "'a.test' switched its key driver and has not been verified" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
SLUIS_BOARDS="a.test" check "the check clears the mark on the board" ./deploy/boards/boards.sh check
[ ! -e "$work/log/a.test.marker" ] || { echo "FAIL the mark is still on the board after a passing check"; fail=1; }

# A deploy that fails after it switched leaves the mark: the card board starts locked, and the units are not active in time.
rm -rf "$work/log" "$work/state/switch-pending"
export DRV_a_test=software SLUIS_BOARDS="a.test"
DEPLOYFAIL_a_test=1 refuses "a deploy that fails after the switch exits non-zero" ./deploy/boards/boards.sh deploy
[ -s "$work/log/a.test.marker" ] && [ "$(cat "$work/state/switch-pending")" = a.test ] || { echo "FAIL a failed deploy left no mark"; fail=1; }

# A board that is only locked (remote.sh exits 10): the deploy exits 0, says so and names the command that gives the PIN. A failed
# board next to it still fails the run, and the switch mark stays whichever way the deploy ended.
rm -rf "$work/log" "$work/state/switch-pending"
export DRV_a_test=software DRV_b_test=software SLUIS_BOARDS="a.test"
DEPLOYLOCKED_a_test=1 check "a deploy whose board is only locked exits 0" ./deploy/boards/boards.sh deploy
grep -q "board a.test: deployed, LOCKED" "$work/out" && grep -q "SLUIS_BOARDS=a.test just boards-unlock" "$work/out" || { echo "FAIL the locked outcome is not said, with the command: $(cat "$work/out")"; fail=1; }
if grep -q "deploy FAILED" "$work/out"; then echo "FAIL a locked board was reported as failed"; fail=1; else echo "ok   and it is not reported as a failed deploy"; fi
rm -rf "$work/log" "$work/state/switch-pending"
export SLUIS_BOARDS="a.test b.test"
unset SLUIS_BOARDS_KEY_DRIVER # each board keeps its own driver, so none switches
DEPLOYLOCKED_a_test=1 DEPLOYFAIL_b_test=1 refuses "a locked board next to a failed one still fails the run" ./deploy/boards/boards.sh deploy
grep -q "board b.test: deploy FAILED" "$work/out" && grep -q "board a.test: deployed, LOCKED" "$work/out" || { echo "FAIL the two outcomes are not both said: $(cat "$work/out")"; fail=1; }
rm -rf "$work/log" "$work/state/switch-pending"
export SLUIS_BOARDS="a.test" SLUIS_BOARDS_KEY_DRIVER=yubikey-piv
DEPLOYFAIL_a_test=1 refuses "and an ordinary failure of remote.sh (status 1) is not taken for the locked outcome" ./deploy/boards/boards.sh deploy
grep -q "LOCKED" "$work/out" && { echo "FAIL a failure was called locked"; fail=1; } || echo "ok   it says FAILED and not LOCKED"
rm -rf "$work/log" "$work/state/switch-pending"
DEPLOYNOSTATE_a_test=10 refuses "a status 10 without the state line is not the locked outcome" ./deploy/boards/boards.sh deploy
grep -q "deploy FAILED" "$work/out" && ! grep -q "LOCKED" "$work/out" || { echo "FAIL a bare 10 was taken for locked: $(cat "$work/out")"; fail=1; }
DEPLOYNOSTATE_a_test=0 refuses "a status 0 without the state line did not wait for its units, and fails" ./deploy/boards/boards.sh deploy
DEPLOYLOCKED_a_test=1 DEPLOYLOCKRC_a_test=1 refuses "the locked line with a status 1 is a failure" ./deploy/boards/boards.sh deploy
DEPLOYLOCKED_a_test=1 DEPLOYLOCKRC_a_test=0 check "the locked line with status 0 is the locked outcome too" ./deploy/boards/boards.sh deploy
grep -q "board a.test: deployed, LOCKED" "$work/out" || { echo "FAIL the locked line with status 0 was not read: $(cat "$work/out")"; fail=1; }

# verifies: a switching board is checked (remote.sh preflight) before it is marked, and a board that fails the check is not
# marked and gets no deploy.
rm -rf "$work/log" "$work/state/switch-pending"
export DRV_a_test=software SLUIS_BOARDS="a.test"
PREFLIGHTFAIL_a_test=1 STUB_TRACE="$work/trace" refuses "a switching board that fails the checks before its switch is refused" ./deploy/boards/boards.sh deploy
grep -q "failed the checks before its switch; it is not marked pending" "$work/out" || { echo "FAIL the refusal does not say why: $(cat "$work/out")"; fail=1; }
if [ -e "$work/log/a.test.marker" ] || [ -s "$work/state/switch-pending" ]; then echo "FAIL a board that failed its checks was marked pending"; fail=1; else echo "ok   and it is not marked, on the board or in the cache"; fi
if grep -q "remote.sh' deploy " "$work/trace"; then echo "FAIL a board that failed its checks was deployed"; fail=1; else echo "ok   and nothing is deployed to it"; fi
rm -f "$work/trace"
STUB_TRACE="$work/trace" check "a switching board that passes the checks is marked, then deployed" ./deploy/boards/boards.sh deploy
order=$(grep -n -e "remote.sh' preflight " -e 'date -u' -e "remote.sh' deploy " "$work/trace" | sed -E "s/^([0-9]+):.*(preflight|date -u|deploy ).*/\2/" | tr '\n' ' ')
if [ "$order" = "preflight date -u deploy  " ]; then echo "ok   in the order: checks, mark, deploy"; else echo "FAIL the order is: $order"; fail=1; fi
rm -f "$work/trace"

# A board in a state the script does not know is refused, whatever the run names, and nothing is sent to it.
for st in masked error broken; do
	rm -rf "$work/log" "$work/state/switch-pending"
	export "DRV_a_test=$st"
	for var in yubikey-piv software ""; do
		SLUIS_BOARDS_KEY_DRIVER=$var refuses "a board whose key driver units are '$st' is refused (driver '${var:-unset}')" ./deploy/boards/boards.sh deploy
		grep -qE "unreadable state|no enabled key driver" "$work/out" || { echo "FAIL no message: $(cat "$work/out")"; fail=1; }
		[ ! -e "$work/log/a.test.files" ] || { echo "FAIL files were sent to a board in state '$st'"; fail=1; }
	done
done
rm -rf "$work/log"
export DRV_a_test=software SSHFAIL_a_test=1
refuses "a board that cannot be reached is refused" ./deploy/boards/boards.sh deploy
grep -q "cannot read the backup driver" "$work/out" || { echo "FAIL no message: $(cat "$work/out")"; fail=1; }
unset SSHFAIL_a_test

# SLUIS_BOARDS_KEY_DRIVER unset: each board keeps the driver it runs, and the files it gets are those of that driver.
unset SLUIS_BOARDS_KEY_DRIVER
rm -f "$work/state/switch-pending"; rm -rf "$work/log"
export SLUIS_BOARDS="a.test b.test c.test" DRV_a_test=yubikey-piv DRV_b_test=software DRV_c_test=none
check "with no driver named every board keeps its own" ./deploy/boards/boards.sh deploy
grep -q "files/card/pcscd-socket.dropin" "$work/log/a.test.files" || { echo "FAIL the card board did not get the card files"; fail=1; }
if grep -q "files/card/" "$work/log/b.test.files" "$work/log/c.test.files"; then echo "FAIL a software board got card files"; fail=1; else echo "ok   the software boards got no card file"; fi
grep -q "bin/drivers/key/software" "$work/log/c.test.files" || { echo "FAIL a board with nothing deployed did not get software"; fail=1; }
[ ! -s "$work/state/switch-pending" ] || { echo "FAIL a run that switched nothing marked a board pending"; fail=1; }

# boards-status: one line for each board, from its card driver: locked or unlocked.
rm -rf "$work/log" "$work/state/switch-pending"
export SLUIS_BOARDS="a.test b.test c.test d.test"
LOCKSTATE_a_test=locked LOCKSTATE_b_test=unlocked LOCKSTATE_c_test=none LOCKSTATE_d_test=unknown ./deploy/boards/boards.sh status >"$work/out" 2>&1 || true
grep -q "^board a.test: locked (the card driver holds no PIN; give it: SLUIS_BOARDS=a.test just boards-unlock)$" "$work/out" || { echo "FAIL status: a locked board is not said: $(cat "$work/out")"; fail=1; }
grep -q "^board b.test: unlocked$" "$work/out" || { echo "FAIL status: an unlocked board is not said: $(cat "$work/out")"; fail=1; }
grep -q "^board c.test: unlocked (no card driver, so no PIN)$" "$work/out" || { echo "FAIL status: a board without the card driver is not said: $(cat "$work/out")"; fail=1; }
grep -q "^board d.test: lock state UNKNOWN" "$work/out" || { echo "FAIL status: an unreadable lock is not said: $(cat "$work/out")"; fail=1; }
[ "$(grep '^board [a-d].test: ' "$work/out" | grep -vc 'rqlite firewall')" = 4 ] && echo "ok   status: one line for each board, from the card driver" || { echo "FAIL status: not one line each: $(cat "$work/out")"; fail=1; }
LOCKSTATE_a_test=unknown refuses "status: a board whose lock cannot be read fails the run" env SLUIS_BOARDS=a.test ./deploy/boards/boards.sh status

# The form of the keys (ADR 0101): a plan lists pairs only when the operator says so and every board of the installation has
# given a pair. PAIR_<board> is the pair a stand-in board prints; a board without it is a release without pairs.
mkpair() { printf '%02220d' "$1" | tr 0-9 A-J; }
says() { grep -qF -- "$1" "$work/out" || { echo "FAIL the output does not say '$1': $(cut -c1-300 "$work/out")"; fail=1; }; }
snapshot() { (cd "$work/state" && for f in $(find . -type f | sort); do echo "$f"; cat "$f"; done) | sha256sum; }
unchanged() { [ "$(snapshot)" = "$before" ] || { echo "FAIL a refused run changed the state"; fail=1; }; }
form_is() { [ "$(cat "$work/state/key-form" 2>/dev/null)" = "$1" ] || { echo "FAIL the recorded form is '$(cat "$work/state/key-form" 2>/dev/null)', want $1"; fail=1; }; }
pair_line() { grep -qxF "$1=$2 $3" "$work/state/pairs" || { echo "FAIL the pairs file lacks the pair of $1"; fail=1; }; }

rm -rf "$work/state" "$work/log"
mkdir -p "$work/state"
ID_a_test=$(mkid 1) ID_b_test=$(mkid 2) ID_c_test=$(mkid 3)
PAIR_a_test=$(mkpair 1) PAIR_b_test=$(mkpair 2)
export ID_a_test ID_b_test ID_c_test PAIR_a_test PAIR_b_test
# The state of an installation from before pairs: ids and the record of boards, no pairs and no form.
printf '# old\n%s\n%s\n%s\n' "$(mkid 1)" "$(mkid 2)" "$(mkid 3)" | sort >"$work/state/recipients"
printf 'a.test=%s\nb.test=%s\nc.test=%s\n' "$(mkid 1)" "$(mkid 2)" "$(mkid 3)" >"$work/state/recipients.boards"
export SLUIS_BOARDS="a.test b.test c.test"
check "with no record of a form the plan is of P-384 keys, whatever pairs the boards give" deploy/boards/boards.sh recipients
form_is p384
pair_line a.test "$(mkid 1)" "$(mkpair 1)"
grep -q '^c.test=' "$work/state/pairs" && { echo "FAIL a board with no pair is in the pairs file"; fail=1; }

before=$(snapshot)
refuses "pairs are not listed while one board of the run gives none" env SLUIS_BOARDS_KEY_FORM=pair deploy/boards/boards.sh recipients
says "recipients:   board c.test"
unchanged
# A run in switch mode names one board; the others count all the same.
SLUIS_BOARDS="b.test" refuses "nor while a board that the run does not name gave none" env SLUIS_BOARDS_KEY_FORM=pair SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 deploy/boards/boards.sh recipients
says "recipients:   board c.test"
unchanged
refuses "a form that is neither pair nor p384 is refused" env SLUIS_BOARDS_KEY_FORM=both deploy/boards/boards.sh recipients
says "want pair or p384"
unchanged
refuses "check refuses such a form too" env SLUIS_BOARDS_KEY_FORM=both deploy/boards/boards.sh check
says "want pair or p384"
PAIR_c_test=abc refuses "a pair that is not one is refused" deploy/boards/boards.sh recipients
says "a public pair that is not one"
unchanged

PAIR_c_test=$(mkpair 3)
export PAIR_c_test
check "pairs are listed when the operator says so and every board gave one" env SLUIS_BOARDS_KEY_FORM=pair deploy/boards/boards.sh recipients
form_is pair
pair_line c.test "$(mkid 3)" "$(mkpair 3)"
check "a run of pairs stays one without the variable" deploy/boards/boards.sh recipients
form_is pair

before=$(snapshot)
PAIR_b_test='' refuses "once of pairs, a board that gives no pair is refused" deploy/boards/boards.sh recipients
says "recipients:   board b.test"
unchanged
SLUIS_BOARDS="a.test" refuses "a left-out board is still refused with pairs" env ID_a_test="$(mkid 11)" deploy/boards/boards.sh recipients
says "a board left out, or a key that was replaced"
unchanged

# A board that switched its key driver has another P-384 half, and so another pair.
SLUIS_BOARDS="b.test" check "a switched board's id and pair are both replaced" env SLUIS_BOARDS_RECIPIENTS_SWITCHED=1 ID_b_test="$(mkid 22)" PAIR_b_test="$(mkpair 22)" deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 22)" "$(mkid 3)")" ] || { echo "FAIL after the switch the ids are: $(ids)"; fail=1; }
pair_line b.test "$(mkid 22)" "$(mkpair 22)"
[ "$(grep -c '^b.test=' "$work/state/pairs")" = 1 ] || { echo "FAIL b.test has more than one pair"; fail=1; }
ID_b_test=$(mkid 22) PAIR_b_test=$(mkpair 22)

SLUIS_BOARDS="a.test b.test" check "REPLACE drops a board, and the plan of pairs no longer needs its pair" env SLUIS_BOARDS_RECIPIENTS_REPLACE=1 deploy/boards/boards.sh recipients
[ "$(ids)" = "$(want "$(mkid 1)" "$(mkid 22)")" ] || { echo "FAIL after REPLACE the ids are: $(ids)"; fail=1; }

SLUIS_BOARDS="a.test" LISTED=true PAIRLISTED=false refuses "check fails while the board's pair is not listed" deploy/boards/boards.sh check
SLUIS_BOARDS="a.test" check "check passes when the pair is listed too" deploy/boards/boards.sh check

# prepare refuses before it removes anything: a pair that is missing, then the BackupPlan's pairs. (A prepare that passes is
# in handoff-test.sh, which has the repository's sources.)
mkdir -p "$work/state/config" && : >"$work/state/config/kept"
cp "$work/state/pairs" "$work/pairs.kept"
grep -v '^b.test=' "$work/pairs.kept" >"$work/state/pairs"
before=$(snapshot)
refuses "prepare refuses a listed board with no pair" deploy/boards/prepare.sh
says "prepare:   board b.test"
unchanged
cp "$work/pairs.kept" "$work/state/pairs"
before=$(snapshot)
refuses "prepare refuses a plan of pairs without the BackupPlan's pairs" deploy/boards/prepare.sh
says "backup-pairs"
unchanged
printf 'restore %s\n' "$(mkpair 5)" >"$work/state/backup-pairs"
before=$(snapshot)
refuses "prepare refuses backup pairs without the recovery line" deploy/boards/prepare.sh
says "backup-pairs"
unchanged
rm -rf "$work/state/config" "$work/state/backup-pairs"

# The way back (section 4 of the plan): only p384, said by the operator.
export SLUIS_BOARDS="a.test b.test"
check "p384 given by the operator goes back" env SLUIS_BOARDS_KEY_FORM=p384 deploy/boards/boards.sh recipients
form_is p384
check "and stays so" deploy/boards/boards.sh recipients
form_is p384
exit "$fail"

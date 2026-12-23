#!/usr/bin/env bash
# Run the test against a real card (drivers/key/yubikey-piv, TestRealCard) from the archive that hardware-build.sh made, with a card
# service of its own. It runs unpacked in /tmp/sluis-hardware, as an ordinary user who may open the USB device of the test card:
#
#   hardware-run.sh card               the test; SLUIS_YUBIKEY_SERIAL names the test card. IT WRITES KEYS TO THE CARD
#                                      (docs/contributing/tools.md, "Hardware tokens")
#   hardware-run.sh no-card <driver>   the card service starts, and <driver>, the built card driver, reaches it and finds no reader.
#                                      For a machine with no reader: it shows that the archive works before a board runs it
#
# The card service and everything it left are gone when the script ends.
set -euo pipefail

dir=/tmp/sluis-hardware
die() { echo "hardware-run: $*" >&2; exit 1; }

[ "$(cd "$(dirname "$0")" && pwd -P)" = "$dir" ] || die "the archive is not unpacked in $dir, the path pcscd was built with"
mode=${1:-}
case "$mode:$#" in
card:1) [ -n "${SLUIS_YUBIKEY_SERIAL:-}" ] || die "SLUIS_YUBIKEY_SERIAL does not name the test card" ;;
no-card:2) driver=$2 ;;
*) die "usage: hardware-run.sh card | no-card <driver>" ;;
esac

export LD_LIBRARY_PATH=$dir/lib PCSCLITE_CSOCK_NAME=$dir/ipc/pcscd.comm
for f in "$dir/pcscd" "$dir/yubikey-piv.test" "$dir"/drivers/ifd-ccid.bundle/Contents/Linux/libccid.so; do
	missing=$(ldd "$f" | grep 'not found' || true)
	[ -z "$missing" ] || die "$(basename "$f") cannot run here: $missing"
done

# Not --debug and not --apdu: the log then holds no message of the card.
"$dir/pcscd" --foreground --info >"$dir/pcscd.log" 2>&1 &
pcscd=$!
stop() {
	code=$?
	kill "$pcscd" 2>/dev/null || true
	wait "$pcscd" 2>/dev/null || true
	if [ "$code" -ne 0 ]; then
		echo "hardware-run: the log of the card service:" >&2
		cat "$dir/pcscd.log" >&2
	fi
	rm -rf "$dir/ipc"
	exit "$code"
}
trap stop EXIT
for _ in $(seq 100); do
	[ ! -S "$PCSCLITE_CSOCK_NAME" ] || break
	kill -0 "$pcscd" 2>/dev/null || die "the card service ended at its start"
	sleep 0.1
done
[ -S "$PCSCLITE_CSOCK_NAME" ] || die "the card service opened no socket"

if [ "$mode" = no-card ]; then
	if said=$("$driver" check --serial 1 2>&1); then die "the driver found a card where there is none"; fi
	grep -q 'there is no reader' <<<"$said" || die "the driver did not find an empty card service: $said"
	echo "hardware-run: the card service answers and has no reader"
	exit 0
fi

"$dir/yubikey-piv.test" -test.v -test.count=1 -test.timeout=10m -test.run '^TestRealCard$' 2>&1 | tee "$dir/test.log"
# A test that is skipped exits 0; here it is a failure.
grep -q '^--- PASS: TestRealCard ' "$dir/test.log" || die "TestRealCard did not run"

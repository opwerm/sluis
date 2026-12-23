#!/usr/bin/env bash
# Build what the test against a real card needs on a test board, as one archive: dist/hardware/bundle.tar.
#
# It runs after native-build.sh, in the same `ubuntu:22.04` and as root (.github/workflows/hardware.yaml), because it uses the Go
# toolchain, the C compiler and the headers which that script installs. It only builds: no test runs and no card is opened.
#
# The archive holds the test binary of drivers/key/yubikey-piv with the card build in, a card service of its own (pcscd, with the driver
# for USB readers and the libraries of both) and hardware-run.sh. The card driver reaches a card through pcscd only (ADR 0006), and a test
# board gives the user of a job the USB device of the test card and no system service: so the job runs its own pcscd, as that user, on a
# socket under its own /tmp. That pcscd is the upstream release of Ubuntu 22.04's version, built here because the paths of the socket and
# of the reader drivers are fixed when it is built, and without polkit, which nobody asks here. The reader driver and libusb are the
# packages of Ubuntu 22.04.
set -euo pipefail

cd "$(dirname "$0")/../.."

[ "$(id -u)" = 0 ] || { echo "hardware-build: run it as root inside ubuntu:22.04, after native-build.sh (see the header)" >&2; exit 1; }
# shellcheck source=/dev/null
. /etc/os-release
[ "${VERSION_ID:-}" = "22.04" ] || { echo "hardware-build: the build is made in Ubuntu 22.04, not ${PRETTY_NAME:-this system}" >&2; exit 1; }
export PATH=/usr/local/go/bin:$PATH
export GOFLAGS=-buildvcs=false GOTOOLCHAIN=local CGO_ENABLED=1
command -v go >/dev/null || { echo "hardware-build: no Go toolchain: run deploy/boards/native-build.sh first" >&2; exit 1; }

# The path on the test board, the same in hardware-run.sh.
dir=/tmp/sluis-hardware
# The upstream tarball, as Ubuntu's archive keeps it; the hash is the one of its signed source index (checked 2026-12-23).
pcsc_version=1.9.5
pcsc_url=https://archive.ubuntu.com/ubuntu/pool/main/p/pcsc-lite/pcsc-lite_${pcsc_version}.orig.tar.bz2
pcsc_sha256=9ee3f9b333537562177893559ad4f7b8d5c23ebe828eef53056c02db14049d08

out=dist/hardware
rm -rf "$out"
mkdir -p "$out/bundle/lib" "$out/bundle/drivers"

echo "== the test binary"
go test -c -trimpath -tags atoom_card,sluis_test -o "$out/bundle/yubikey-piv.test" ./drivers/key/yubikey-piv

echo "== the card service"
export DEBIAN_FRONTEND=noninteractive
apt-get install -y -qq --no-install-recommends bzip2 libccid libpcsclite1 libudev-dev libusb-1.0-0 make >/dev/null
src=$(mktemp -d)
trap 'rm -rf "$src"' EXIT
curl -fsSL --retry 5 --retry-all-errors "$pcsc_url" -o "$src/pcsc.tar.bz2"
echo "$pcsc_sha256  $src/pcsc.tar.bz2" | sha256sum -c - >/dev/null
tar -C "$src" --no-same-owner -xjf "$src/pcsc.tar.bz2"
if ! (
	cd "$src/pcsc-lite-$pcsc_version"
	./configure --disable-libsystemd --disable-serial --disable-documentation \
		--enable-ipcdir="$dir/ipc" --enable-usbdropdir="$dir/drivers"
	make -C src -j "$(nproc)" pcscd
) >"$src/build.log" 2>&1; then
	tail -n 40 "$src/build.log" >&2
	echo "hardware-build: pcscd was not built" >&2
	exit 1
fi
install -m 0755 "$src/pcsc-lite-$pcsc_version/src/pcscd" "$out/bundle/pcscd"
# -L: the package has links to its configuration and its versioned library, and the archive holds files only.
cp -rL /usr/lib/pcsc/drivers/ifd-ccid.bundle "$out/bundle/drivers/"
libs=$(ldconfig -p)
for lib in libpcsclite.so.1 libusb-1.0.so.0; do
	path=$(awk -v l="$lib" '$1 == l { print $NF; exit }' <<<"$libs")
	[ -n "$path" ] || { echo "hardware-build: no $lib" >&2; exit 1; }
	cp -L "$path" "$out/bundle/lib/$lib"
done
install -m 0755 deploy/boards/hardware-run.sh "$out/bundle/hardware-run.sh"

tar -C "$out/bundle" --owner=0 --group=0 -cf "$out/bundle.tar" .
tar -tvf "$out/bundle.tar"

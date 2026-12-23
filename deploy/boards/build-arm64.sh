#!/usr/bin/env bash
# Cross-compile every executable of sluis for the arm64 boards into dist/arm64/, and check what came out.
#
#   Go    actors/<a>, drivers/<owner>/<d>, cli/<c>   CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath
#   Rust  the same directories                        cargo zigbuild --release --target aarch64-unknown-linux-musl
#
# The output keeps the directory: dist/arm64/actors/<a>, dist/arm64/drivers/<owner>/<d>, dist/arm64/cli/<c>
# (docs/runtimes/bare-metal.md, "Deploy and prove on three boards"). Run it from the repository root: `just build-arm64`.
# A build that makes no binary, or one that is not a static aarch64 ELF, fails.
#
# The executables that link a C library (deploy/boards/native.list: the card driver) are not cross-compiled here, because
# CGO is off. `just build-arm64-native` builds them natively in an Ubuntu 22.04 userland; this script copies them from
# dist/native/arm64 when they exist and checks that they are dynamically linked aarch64 ELF files.
set -euo pipefail

for tool in go cargo jq file; do
	command -v "$tool" >/dev/null || { echo "build-arm64: $tool is not on PATH (run it as: devbox run -- just build-arm64)" >&2; exit 1; }
done

target=aarch64-unknown-linux-musl
out=dist/arm64
version_pkg=github.com/opwerm/sluis/v2/kits/go/version
version=${SLUIS_VERSION:-0.0.0-dev}

rm -rf "$out"
mkdir -p "$out"
built=()

# The native list: executables that link a C library (the card driver). A cross-compile with CGO off cannot make them,
# and would make a driver that cannot open a card; `just build-arm64-native` makes them, and they are copied below.
native=()
while IFS=$'\t' read -r pkg _tags; do
	[ -n "$pkg" ] || continue
	[[ "$pkg" != '#'* ]] || continue
	native+=("$pkg")
done <deploy/boards/native.list
is_native() { # package
	local n
	for n in "${native[@]}"; do [ "$n" = "$1" ] && return 0; done
	return 1
}

# Go: every package main below actors/, drivers/ and cli/. The test binaries (kits/conformance) are not product.
# The list is made before the loop, outside a process substitution, so that a failed `go list` stops the build.
# An empty pattern only warns ("matched no packages"); a real error shows, and fails.
errs=$(mktemp)
if ! gopkgs=$(go list -f '{{if eq .Name "main"}}{{.ImportPath}}{{end}}' ./actors/... ./drivers/... ./cli/... 2>"$errs"); then
	cat "$errs" >&2
	rm -f "$errs"
	echo "build-arm64: go list failed" >&2
	exit 1
fi
rm -f "$errs"
module=$(go list -m)
gopkgs=${gopkgs//"$module"\//}
while IFS= read -r rel; do
	[ -n "$rel" ] || continue
	if is_native "$rel"; then continue; fi
	echo "go    $rel"
	mkdir -p "$out/$(dirname "$rel")"
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "-s -w -X ${version_pkg}.Version=${version}" -o "$out/$rel" "./$rel"
	built+=("$rel")
done <<<"$gopkgs"

# Rust: every package of the workspace below actors/ and drivers/ that has a binary. cargo metadata names the
# directory of the manifest; the binary is copied to the same place in dist.
root=$(pwd)
meta=$(cargo metadata --format-version 1 --no-deps)
tdir=$(jq -r .target_directory <<<"$meta")
rustbins=$(jq -r '.packages[] | . as $p | $p.targets[] | select(.kind | index("bin")) | [$p.name, ($p.manifest_path | rtrimstr("/Cargo.toml")), .name] | @tsv' <<<"$meta")
while IFS=$'\t' read -r pkg dir bin; do
	[ -n "$pkg" ] || continue
	rel=${dir#"$root"/}
	case "$rel" in actors/* | drivers/*/* | cli/*) ;; *) continue ;; esac
	echo "rust  $rel ($pkg)"
	SLUIS_VERSION=$version cargo zigbuild --release --target "$target" -p "$pkg"
	mkdir -p "$out/$(dirname "$rel")"
	install -m 0755 "$tdir/$target/release/$bin" "$out/$rel"
	built+=("$rel")
done <<<"$rustbins"

# The native executables, when `just build-arm64-native` made them: dynamically linked, so they are not held to the
# static check below. One that is not there is said, not hidden: a board without the card driver runs the software
# driver only.
nativeout=dist/native/arm64
dynamic=()
for rel in "${native[@]}"; do
	if [ -f "$nativeout/$rel" ]; then
		echo "nat   $rel (from $nativeout)"
		mkdir -p "$out/$(dirname "$rel")"
		install -m 0755 "$nativeout/$rel" "$out/$rel"
		built+=("$rel")
		dynamic+=("$rel")
	else
		echo "build-arm64: note: $rel is built natively and $nativeout/$rel does not exist (run: just build-arm64-native); it is not in $out" >&2
	fi
done

[ "${#built[@]}" -gt 0 ] || { echo "build-arm64: no executable found below actors/, drivers/ or cli/: nothing was built" >&2; exit 1; }

# Every output is a statically linked ARM aarch64 ELF executable.
bad=0
for rel in "${built[@]}"; do
	desc=$(file -b "$out/$rel")
	link="statically linked"
	for d in "${dynamic[@]}"; do [ "$d" = "$rel" ] && link="dynamically linked"; done
	for want in "ELF 64-bit LSB" "ARM aarch64" "$link"; do
		case "$desc" in *"$want"*) ;; *) echo "build-arm64: $rel: not \"$want\": $desc" >&2; bad=1 ;; esac
	done
	printf '%-40s %s\n' "$rel" "$desc"
done
[ "$bad" -eq 0 ] || exit 1
echo "build-arm64: ${#built[@]} executables in $out"

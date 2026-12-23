#!/usr/bin/env bash
# Sign the trees of the preview repository in place, with OpenPGP (docs/distribution/packages.md, "Preview packages").
#
#   GNUPGHOME=<dir> tools/release/preview-sign.sh <repo-dir> <key fingerprint>
#
# <repo-dir> is the output of preview-repo.sh. What a client verifies is the metadata, which carries the hash of every package: the
# Release file of apt (InRelease, Release.gpg) and the repomd.xml of each dnf tree (repomd.xml.asc). The public key goes to
# keys/sluis-preview.asc. The key is the PREVIEW key and never the release key. GNUPGHOME must name a directory made for this: the
# script refuses to use the keyring of the person who runs it.
set -euo pipefail
repo=${1:?usage: preview-sign.sh <repo-dir> <key fingerprint>}
key=${2:?usage: preview-sign.sh <repo-dir> <key fingerprint>}
[ -n "${GNUPGHOME:-}" ] && [ "$(realpath "$GNUPGHOME")" != "$(realpath -m "$HOME/.gnupg")" ] || { echo "preview-sign: set GNUPGHOME to a directory with the preview key alone" >&2; exit 2; }
[[ "$key" =~ ^[0-9A-F]{40}$ ]] || { echo "preview-sign: '$key' is not the fingerprint of a key" >&2; exit 2; }
dists=$repo/apt/dists/preview
[ -f "$dists/Release" ] || { echo "preview-sign: $repo is not the output of preview-repo.sh" >&2; exit 2; }

sign() { gpg --batch --yes --quiet --digest-algo SHA512 --local-user "$key!" "$@"; }
sign --output "$dists/InRelease" --clearsign "$dists/Release"
sign --output "$dists/Release.gpg" --armor --detach-sign "$dists/Release"
for arch in x86_64 aarch64; do
    md=$repo/dnf/$arch/repodata/repomd.xml
    sign --output "$md.asc" --armor --detach-sign "$md"
done
mkdir -p "$repo/keys"
gpg --batch --yes --quiet --armor --output "$repo/keys/sluis-preview.asc" --export "$key"
echo "preview-sign: signed $repo with $key"

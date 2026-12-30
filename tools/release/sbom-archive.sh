#!/usr/bin/env bash
# The SPDX JSON SBOM of one release archive, made by syft (ADR 0013, "Signing and checksums"). GoReleaser calls it from the
# stage `sboms` with the archive and the document to write. syft reads an archive as one file, so the archive is unpacked
# into a scratch directory first and the directory is scanned: the executable inside is where syft finds the Go modules
# (the build info of the binary) and the Rust crates (the list `cargo auditable` puts in it).
# The archive of the console holds its pages too. Their script is one minified file, in which syft can find no npm package. The build
# of the pages knows what it linked and heads each licence text of pages/third-party-licences.txt with "<name> <version> (<licence>)",
# so these packages are added from there. `tools/release check-sboms` compares the two again.
#
#   tools/release/sbom-archive.sh <archive.tar.gz> <document>
set -euo pipefail
[ "$#" -eq 2 ] || { echo "usage: sbom-archive.sh <archive.tar.gz> <document>" >&2; exit 2; }
archive=$1
document=$2
[ -f "$archive" ] || { echo "sbom-archive: $archive is not a file" >&2; exit 1; }
scratch=$(mktemp -d)
trap 'rm -rf "$scratch"' EXIT
tar -xzf "$archive" -C "$scratch"
name=$(basename "$archive" .tar.gz)
syft scan "dir:$scratch" --source-name "$name" --quiet --output "spdx-json=$document"
licences=$scratch/pages/third-party-licences.txt
if [ -d "$scratch/pages" ]; then
    [ -s "$licences" ] || { echo "sbom-archive: $archive has pages without their licence texts" >&2; exit 1; }
    linked=$(awk 'NR == 1 || (after && $0 != "") { print; after = 0 } /^={80}$/ { after = 1 }' "$licences" | jq --raw-input --slurp '
        split("\n") | map(select(. != "")) | map(
            (capture("^(?<name>(@[a-z0-9._-]+/)?[a-z0-9._-]+) (?<version>[0-9][0-9A-Za-z.+-]*) \\((?<licence>[^\t]+)\\)$")
                // error("no name, version and licence: \(.)"))
            | .licence |= sub("^\\((?<all>.*)\\)$"; "\(.all)"))')
    [ "$(jq length <<<"$linked")" -gt 0 ] || { echo "sbom-archive: the licence texts of $archive name no package" >&2; exit 1; }
    jq --argjson linked "$linked" '
        (.relationships[] | select(.spdxElementId == "SPDXRef-DOCUMENT" and .relationshipType == "DESCRIBES") | .relatedSpdxElement) as $root
        | ($linked | map(. + {id: ("SPDXRef-Package-npm-" + ("\(.name)-\(.version)" | gsub("[^A-Za-z0-9.-]+"; "-")))})) as $npm
        | .packages += ($npm | map({
            name, SPDXID: .id, versionInfo: .version, supplier: "NOASSERTION", downloadLocation: "NOASSERTION", filesAnalyzed: false,
            sourceInfo: "linked into the script of the pages, as pages/third-party-licences.txt says",
            licenseConcluded: "NOASSERTION", licenseDeclared: .licence, copyrightText: "NOASSERTION",
            externalRefs: [{referenceCategory: "PACKAGE-MANAGER", referenceType: "purl",
                referenceLocator: "pkg:npm/\(.name | sub("^@"; "%40"))@\(.version | gsub("\\+"; "%2B"))"}]}))
        | .relationships += ($npm | map({spdxElementId: $root, relatedSpdxElement: .id, relationshipType: "CONTAINS"}))
    ' "$document" >"$scratch/document"
    cp "$scratch/document" "$document"
fi
[ -s "$document" ] || { echo "sbom-archive: syft wrote nothing for $archive" >&2; exit 1; }

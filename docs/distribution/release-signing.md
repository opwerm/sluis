---
title: Release signing
description: "What a sluis release carries (checksums and SBOMs), and the design for signing it, which is in Backlog: verification, the OpenPGP release key, CI uploads."
status: target
sidebar:
  order: 1
---

**Signing release artifacts is planned and not built:** no release artifact is signed.

The decision is in [0013](/decisions/0013-release-train-packaging-and-distribution/#signing-and-checksums), and the work is in Backlog ([Roadmap](/roadmap/#later)).

## What a release carries today

- A `.sha256` per file and a `SHA256SUMS` for the release.
- An SPDX JSON SBOM per archive and per image.
- A git tag, signed by hand with the signer's own OpenPGP key.

GitHub Releases is the immutable record. The distribution site is to serve the same files, and when they differ, the release is right. atoom's drivers are verified against [atoom's release](https://github.com/truvity/atoom/blob/master/docs/release.md).

## A release, before it is signed

Take `SHA256SUMS` from the GitHub release and check each file against it:

```sh
# Example
gh release download v0.1.0 --repo truvity/sluis --pattern SHA256SUMS
sha256sum -c SHA256SUMS --ignore-missing
```

This catches a damaged or swapped download. A `.sha256` file taken from the same place as the download proves only that it is whole. Use image digests, not tags; a Helm chart pins its images by digest.

## What is planned

In this order ([0013](/decisions/0013-release-train-packaging-and-distribution/#signing-and-checksums), [0024](/decisions/0024-root-custody-and-the-signing-api/#signed-releases)):

1. GitHub build-provenance attestations, SBOM attestations and keyless cosign signatures on images, made by the CI build with no stored key. An image's provenance is then checked with `gh attestation verify oci://ghcr.io/truvity/sluis/<image>@sha256:<digest> --repo truvity/sluis`, and its signature with `cosign verify`.
2. Once [ritueel](https://ritueel.id) has held its first ceremony and its drill, `SHA256SUMS.asc`, a detached OpenPGP signature made through the [signing API](/decisions/0024-root-custody-and-the-signing-api/#the-signing-api) and checked with `gpgv` or `sqv` against the release keyring ([#874](https://github.com/truvity/sluis/issues/874)).
3. Signed apt and dnf repository metadata ([#1074](https://github.com/truvity/sluis/issues/1074)). When a repository starts failing after a subkey's expiry date, refresh the keyring package. apt reports `NO_PUBKEY` or `BADSIG` when the keyring or the metadata is not the one you set up.
4. Later, rpm header signatures, and release tags signed by the release subkey ([#1075](https://github.com/truvity/sluis/issues/1075)).

[Preview packages](/distribution/packages/#preview-packages) are not releases, and their preview key says nothing about one ([0080](/decisions/0080-the-preview-repository-is-signed-with-a-preview-key-of-its-own/)).

## How a release is verified

This is the rule for when build provenance exists; until then a verifier checks the checksums and the signed tag. A verifier that accepts a sluis release requires both of these, and either one alone is not enough ([0042](/decisions/0042-sluis-syncs-company-issued-openpgp-keys-to-staff-github-accounts/)):

1. **The signed release tag.** `git verify-tag` passes against the signer's key. A tag says who vouches for the release.
2. **The build provenance that names the tag's commit.** `gh attestation verify` passes for the artifact, and the commit it names is the commit the tag points to (`git rev-parse <tag>^{commit}`). Provenance says which workflow built the file; it is GitHub's statement, not a signature by a sluis key.

A pull request cannot make either: the signing API refuses a workload that comes from a pull request, and a workflow lint refuses `id-token: write` in any job that a pull-request trigger reaches, also through `workflow_call` ([REQ-SUPPLY-044](/requirements/supply/#REQ-SUPPLY-044)).

:::note[Proposed]
The exact command that compares the commit in the attestation with the tag's commit is written with the verification script ([#874](https://github.com/truvity/sluis/issues/874)); the rule above holds without it.
:::

## The OpenPGP release key

A dedicated sluis release identity, not anyone's personal key. None exists yet.

- **The primaries are ritueel's:** two, one on each root card, used only at its yearly ceremony, for redundancy and not two-person control ([how they are kept](https://github.com/truvity/ritueel/blob/main/docs/learn/openpgp-release-keys.md)).
- **A release subkey does the work,** held in a cloud key service and reached by CI through the signing API ([0024](/decisions/0024-root-custody-and-the-signing-api/#signed-releases)). It lasts about 13 months and is extended each year ([key status](/concepts/keys/)).
- **Users verify with the keyring package,** which carries both primaries and every current subkey binding. A verifier that holds only one primary cannot check a subkey that the other bound.
- **A subkey is revoked by the primary of the year.** It is dropped from the next keyring package, and its revocation signature is still published.
- **Finding the key.** The primaries' fingerprints are to be published on the project site and in `SECURITY.md`; compare both before you trust a keyring. Further channels are ritueel's research ([truvity/ritueel#28](https://github.com/truvity/ritueel/issues/28)).

The signature does not show that the code is free of bugs. The subkey signs with no person present, so a compromised signing API could sign a bad file until the subkey is revoked. Build provenance and the immutable release are checks that do not depend on the subkey.

### What verifiers need

Measured on 2026-10-29 and 2026-10-31 with `gpg` and `gpgv` 2.2.27 to 2.4.8, `sqv` 1.1.0 to 1.5.0, apt 2.4 to 3.0 and rpm 6.0 (rpm-sequoia): every verifier accepts ECDSA P-384 signatures on version 4 keys.

- **`gpgv` needs a binary keyring.** It cannot read an armoured file. apt takes either a binary `.gpg` or an armoured `.asc` in `Signed-By`.
- **rpm imports armoured keys only.**
- **apt's `Release.gpg` must be armoured.** A binary detached signature fails with `NODATA` (apt 2.4, checked again on 2026-10-31).

## How CI uploads

Planned: the release workflow exchanges its GitHub OIDC token with sluis for a short-lived upload token for the distribution site, so CI holds no static upload key and only the identity that the policy names can publish. It needs the GitHub add-on (the `github-oidc` verifier) and the Cloudflare add-on, which do not exist yet. Until then CI publishes to GitHub Releases and GHCR with the workflow's own token ([Packages](/distribution/packages/#releasing)).

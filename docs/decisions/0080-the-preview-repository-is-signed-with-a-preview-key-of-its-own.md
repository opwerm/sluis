# 0080 — The preview repository is signed with a preview key of its own

**Status:** Accepted
**Date:** 2026-12-23

> **Amended 2026-12-25.** Under "Decision", "One job can use it": the job is no longer a workflow of this repository. A job beside the preview server fetches the unsigned build from the CI of `main`, checks that it belongs to a push to `main` that passed CI, reads the key from the secret store into memory, signs and deletes it. No workflow can read the key now. Under "Consequences", whoever can change a workflow on `main` can still get a build signed, but cannot reach the key. Everything else stands.

Proposal: [issue #1074](https://github.com/truvity/sluis/issues/1074).

## Context

The packages of every green push to `main` are built and tested as preview builds ([Preview packages](/distribution/packages/#preview-packages)). A test host should install them with its own package manager, and a package manager wants a signed repository: without a signature, whoever controls the server or its name chooses what runs as root on the host.

[0013](/decisions/0013-release-train-packaging-and-distribution/#signing-and-checksums) says that nothing is signed with OpenPGP before the roots exist, because a signature that no later root vouches for teaches users to trust a key that is thrown away. That reason is about releases and the people who use them. A preview has neither: it goes to test hosts of whoever runs the preview server, for days.

## Decision

- **The metadata of a preview repository is signed with an OpenPGP key that signs previews and nothing else.** It is an ed25519 key that expires after one year. Its user ID says that it is not a release key.
- **What the signature promises:** the CI of `main` built these packages from a commit of `main` that passed CI, the packages could be installed, and nobody changed them since.
- **What it does not promise:** that the commit is good, that anyone reviewed it for release, that a newer build does not exist, or that the next build is compatible. It says nothing about a release.
- **No root vouches for the key, and nothing may be made to look as if one did.** It is not cross-signed, not published on a key server or on the project site, and not in the keyring of the releases. A host gets its public part from the people who run the preview server, and never from that server.
- **No release artifact is signed with it,** and a host that installs releases does not need it.
- **One job can use it.** The key is in a secret store outside the source host. A workflow that runs for `main` only signs in there with its short-lived identity token, reads the key into memory, signs and deletes it. No pull request, branch or fork can read it, and the job runs no program that a build or a dependency made. No copy of the key is stored as a secret of the repository.
- **Each build is a repository of its own,** with an address that never changes, beside one address that always leads to the newest build. A signature is made once for each build and never again.
- **A key that may be known is replaced,** and the builds it signed are removed. There is no revocation certificate, because the hosts that trust the key are known.

This record partly supersedes [0013](/decisions/0013-release-train-packaging-and-distribution/): the rule "Nothing is signed with OpenPGP before the roots exist" in its section "Signing and checksums", for the preview repository only. For releases the rule stands, and so does every other part of 0013.

The key is made in memory and stored, so it can be copied by whoever may read the store. That is an exception to the rule that keys are never extractable, for this key only: the signing API ([0024](/decisions/0024-root-custody-and-the-signing-api/)) does not exist yet, and a package manager verifies nothing but OpenPGP.

## Consequences

- A test host installs and upgrades previews with the signature required, and a server that is taken over can withhold builds but cannot make one.
- Whoever can change a workflow on `main` can sign a preview. That is the same trust as in the packages themselves.
- A test host holds a key that expires. Somebody has to extend it once a year and give the hosts the new public part.
- A host that trusts both the preview repository and a release repository trusts the weaker of the two. Previews are for test hosts.

## Roads not taken

- **No signature, and trust in the TLS connection.** No key to keep. The server and everyone who can write to its disk could then choose what runs as root on the hosts.
- **The release key, or a subkey of it.** One key for users to know. It does not exist before the roots do, and a key that signs every push must not vouch for a release.
- **Wait for the signing API.** The key would never leave a card or a cloud key service. The test hosts need previews in order to test, among other things, what the signing API will run on.
- **A keyless signature (Sigstore).** No key to keep; neither apt nor dnf verifies one.
- **A key in the repository's secrets at the source host.** No secret store to run. Every workflow file on a branch of the repository could ask for it, and it could not be read back to renew it.
- **One repository of the newest 20 builds.** One address, and a host picks a version by name. Every publish would then rewrite and re-sign the metadata of all builds, and a signature would no longer belong to one tested build.

## Follow-ups

- When the signing API signs repository metadata ([#1074](https://github.com/truvity/sluis/issues/1074)), the preview key moves behind it and stops being extractable.

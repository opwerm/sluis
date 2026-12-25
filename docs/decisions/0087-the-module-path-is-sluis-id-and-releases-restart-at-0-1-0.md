# 0087 — The Go module path is `sluis.id`, and the releases of this line restart at 0.1.0

**Status:** Accepted
**Date:** 2026-12-25

Proposal: [issue #909](https://github.com/truvity/sluis/issues/909).

## Context

[0013](/decisions/0013-release-train-packaging-and-distribution/#one-version) numbers the releases of this line 2.x, after the line's name, v2, and [0084](/decisions/0084-the-go-module-path-is-on-the-projects-own-domain/) makes the main Go module `sluis.id/v2`, because Go asks a module of major version 2 to carry the suffix. A version number promises something that a line's name does not: 2.0.0 reads as a second generation that is finished, and one alpha has been published under it, `v2.0.0-alpha.1`. No program outside the repository imports the module, and no installation exists other than tests of the alpha.

## Decision

- **The main Go module is `sluis.id`,** with no version suffix. Any other Go module of the repository has a path under it.
- **The releases of this line restart at 0.1.0.** A release is a tag `v0.<minor>.<patch>`, with an optional pre-release (`-alpha.<n>`). A release of this line is such a tag on this line's own history. A tag `v1.*` is of the line of v1 and is never taken for this line, and neither are the tags `v0.14.9` to `v0.17.1` that the line of v1 has from before its 1.0.0.
- **`v2.0.0-alpha.1` stays as it is,** as history. Until a `v0.*` tag exists, it is the release that the checks for breaking changes compare with, and the one that the upgrade and downgrade test starts from.
- **From 0.1.0 on, an update from one release to the next always works.** It keeps the stored data and the configuration, it can roll through an installation without a stop, and the release before it can take over again. This is the rule "N and N-1" of [0001](/decisions/0001-v1-and-v2-lines/), for the parts of sluis among themselves and for everything it stores. It starts at 0.1.0 and not at v2.0.0: no release is numbered 2.0.0. Between pre-releases before 0.1.0 anything may change.
- **The interfaces for other programs are frozen from 1.0.0 on, and not before.** They are the protocol contracts that a program outside sluis calls, and the client library. Until 1.0.0 a minor release (`0.<minor>.0`) may change them, so another program may need a change after an update. The CHANGELOG names each such change and says what to do; a patch release makes none.
- **A preview build before the first release is `0.1.0-alpha.0.<time>.g<commit>`,** which sorts below 0.1.0 and below its alphas from `alpha.1` on. After it, the version is made from the last `v0.*` tag as before.

**What does not change:** the Protobuf package names such as `sluis.kv.v2alpha1`, the URL paths, the `$id` of each schema, the stored formats, the names "v1" and "v2" for the two lines, the `/v1/` documentation, the decision records and the CHANGELOG entries that exist. A name in the wire protocol says which contract is spoken, not which release speaks it, and a published `$id` never changes ([0004](/decisions/0004-the-data-model/)).

This record partly supersedes:

- [0084](/decisions/0084-the-go-module-path-is-on-the-projects-own-domain/): the suffix `/v2`, and the sentence that the version does not change. The path on the project's own domain stands.
- [0013](/decisions/0013-release-train-packaging-and-distribution/): in "One version", the 2.x versions, the module suffix, and the pre-releases before v2.0.0; in "Compatibility between releases", that the rules hold from v2.0.0, and that the interfaces for other programs are held to them before 1.0.0. One version for every artifact, one tag for all modules and every other part stand.
- [0001](/decisions/0001-v1-and-v2-lines/): in "N and N-1 inside a major version", the sentence that the rule holds from v2.0.0, and, until 1.0.0, the sentence that a client library built with N-1 keeps working against a server of N. The rule itself stands.

## Consequences

- **The order of packages goes backwards once.** For dpkg and rpm, 0.1.0 is lower than 2.0.0~alpha.1, so an installation of the alpha, or of a preview build made after it, moves to this line by a downgrade that somebody allows. An ordinary upgrade leaves it where it is.
- The path `sluis.id` can carry the major versions 0 and 1. The repository's `v1.*` tags are the line of v1, so a 1.0.0 of this line needs a decision of its own on its tags first.
- Where a record says "inside a major version" about an update, stored data or a rollback, it holds inside major version 0 from 0.1.0 on.
- A change that breaks a caller in 0.x still needs care inside sluis: its own parts of two neighbouring releases talk to each other during an update, so a contract between them changes by expand and contract.
- In a repository that holds both lines, the version numbers of v1's early tags are taken: this line cannot use them again.
- A program that imported `sluis.id/v2` changes its imports once. None is known to exist.

## Roads not taken

- **Keep `/v2` and the 2.x numbers.** Nothing to change. The numbers would go on saying that this is a second major version of something that has not had a first release.
- **Freeze the interfaces at 0.1.0 as well.** Other programs would never need a change. The first users would then fix interfaces that nobody has used yet, and each mistake in them would stay for a whole major version.
- **Promise nothing before 1.0.0.** It leaves the most freedom. An installation would risk its data at every update, so nobody could run a 0.x release for real.
- **Go on at 2.0.0 and hide the suffix.** It would serve `sluis.id` for the module that is tagged 2.x. Go refuses a module at major version 2 whose path has no suffix, so the path cannot hide the number.

## Follow-ups

- The answer for Go clients on `sluis.id`, with the first release that others may import ([#909](https://github.com/truvity/sluis/issues/909)).

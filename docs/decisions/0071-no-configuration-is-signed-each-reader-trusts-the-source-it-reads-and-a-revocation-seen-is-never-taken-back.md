# 0071 — No configuration is signed: each reader trusts the source it reads, and a revocation, once seen, is never taken back

**Status:** Accepted
**Date:** 2026-12-17

Proposal: [issue #2105](https://github.com/truvity/sluis/issues/2105).

> **Amended 2026-12-27.** The yubikey-piv driver still reads the `KeyPlan` itself, but key@ no longer passes it any bytes of the plan, so there is nothing to check them against. The driver also reads the revocation declaration and releases no PIN to a key that it names ([0006](/decisions/0006-keys-and-sealing/#touch-and-pin)).

## Context

Until now every config document was a signed document. A publisher key signed it as a JWS with a sequence number, the public keys of the publishers were pinned in the [bootstrap file](/reference/bootstrap-file/), a regulated party's policy carried a second signature, store@ verified each document before it parsed a byte ([0005](/decisions/0005-the-store/#configuration-loading)), and key@ verified the `KeyPlan`, the `Boundary` and a revocation declaration a second time, in Go, under the publishers of its own copy of the bootstrap file, with a mark of the highest sequence in its own state directory ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap), [0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration)).

The signature never carried the trust it was credited with. [0005](/decisions/0005-the-store/#configuration-loading) already says that "that the commit was reviewed is the branch protection of the repository, not the signature": the signature proves who published these bytes, and it proves nothing about what was reviewed. What it cost is a publishing pipeline that holds keys, a pin that needs a restart to change, a second verifier in another language with its own vectors, sequence marks whose loss or lead stops a start, and a weaker guarantee on a runtime with no durable local state, where a cold start takes the newest validly signed document whatever its sequence.

No earlier record decides that configuration is not signed. This record is that decision, and it also states what follows from it in key@, in the card driver and in store@. The maintainer decided on 2026-12-17: configuration is not signed. What makes a document trustworthy is the path it travels. Only owners write the source. For a regulated party's changes the source is a git source that requires two approvers. Each reader reads the source with its own workload identity, from a location it can only read.

## Decision

### Configuration is plain, and the path is the trust

- **A config document is its payload and nothing else.** There is no header, no signature, no sequence number and no list of publishers. A document in the signed form is refused by key@ and by the card driver as not plain, and `kits/go/configpayload` is their one strict reader. The format of a payload is unchanged ([Config documents](/reference/signed-config/)).
- **Only owners write the source.** The source of a boundary's configuration is written by the people who own the installation, through a reviewed change. A regulated party's change to its policy needs two required approvers on the source, and the second approver is the party's. The two signatures of [0007](/decisions/0007-policy-and-sealed-grants/#a-regulated-partys-policy) become two approvals, which the source enforces and the audit trail of the source records. Neither party can change the policy alone.
- **Each reader reads with its own identity, from a read-only location.** A reader mounts or fetches the source under its own workload identity and cannot write it. On a host and in the local installation the source is a config directory, `/etc/sluis/config/<boundary>`, made by root and mounted read-only (`ReadOnlyPaths=`, `:ro`) into every unit that reads it. No unit writes it, and the user of store@ has no write access to it. The generators of the units and of the compose file, and their tests, enforce this.

### key@ and the card driver trust the source, not store@

- **key@ reads the `KeyPlan`, the `Boundary` and the revocation declaration itself,** as plain documents, from its `--config-dir`, read-only. `--config-dir` replaces `--bootstrap`, and key@ no longer asks store@ for these documents (`GetSignedConfig` is not called). What store@ says about a kind is never used. A compromised store@ still cannot choose who receives a data key or relax the floor of the software key driver in production, because it cannot write what key@ reads ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)).
- **A document that key@ refuses never replaces the one it holds.** A signed document, a document that is not plain or not the kind, or one that cannot be read is audited once for each distinct document and reason. After the start key@ keeps the value it holds. At the start, with nothing held, key@ does not start.
- **The yubikey-piv driver reads the `KeyPlan` itself,** from the same directory, read-only, and checks the bytes that key@ passes for a PIN release against it ([0006](/decisions/0006-keys-and-sealing/#touch-and-pin)).
- **store@ reads plain documents from its source,** in the trusted-source mode of atoom's state block, with no pinned publisher, no `co_signs` and no `seq`. A `publishers` block left in its bootstrap file is ignored: store@ reads the file, uses no key of the block, and warns at every start that the block is ignored and that configuration is not signature-checked. The snapshot, the all-or-nothing reload, the refusal of a cold start on any other failure, the config-set checks and `sluis config check` stand as [0005](/decisions/0005-the-store/#configuration-loading) and [0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/) state them. The audit fact of a start or a reload names, for each document, its kind and the SHA-384 of its payload.

### A revocation is published like any change, and is sticky in key@

- **A revocation has two parts.** Producing the key material and the decision, that a key is compromised and which keys to revoke, is the job of the key ceremony, an offline procedure that is not infrastructure code. Publishing the revocation is a normal configuration update through the same loop: the ceremony's declaration is a plain document of the source, read by key@. A declaration also reaches key@ on its root-only admin socket as before ([0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/)), as the same plain document.
- **key@ checks no ceremony signature.** What admits a declaration is the path: the source's write path, or root on the node. A declaration can only tighten, which is why the path alone can carry it.
- **A revocation is sticky.** A key that key@ has seen revoked never un-revokes. key@ keeps the set of the keys it has seen revoked in its state directory (`revocations.sticky`), restores it at every start, and consults it at every Sign. If the entry of a key disappears from the source, through an edit, a revert or a rollback of the source, key@ keeps the revocation, writes the audit fact `key.revocation.removed` and increments the metric `sluis_key_revocation_removed_total`, once for each removal. An alert rule outside key@ pages on the metric. Taking a revocation back is a decision that only a new key can express.
- **Retry, unknown keys and the closed list of reasons stand.** The same declaration again completes one that a store@ failure stopped half way, a key key@ does not know is refused unless the declaration says `allow_unknown`, and a wrapping key is refused whatever the declaration says ([0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#the-declaration)).

### The rollback floor is an accepted loss

- **Without signed sequence numbers a source rolled back to an older plain document is accepted.** key@ keeps no mark of a highest document, and store@ keeps no sequence. The mitigation is the write path, not a floor: only owners write the source, a regulated party's change needs two approvers, and every start and reload is an audit fact with the digest of each document, so a reviewer finds an older document by comparing it with the head of the reviewed branch. A rollback cannot loosen a revocation, because a revocation is sticky.
- **The residual that [0005](/decisions/0005-the-store/#configuration-loading) stated for a cold start is now the rule on every runtime:** the source is believed. An attacker needs the right to write the source, and no key of a publisher is left to steal.

### What this supersedes

This record supersedes the parts below, in whole or in part. Everything else in those records stands. A record whose status already names another record keeps that status, and this record's note at its top names the parts.

| Record | Part superseded |
|---|---|
| [0004](/decisions/0004-the-data-model/) | "Config is read-only and signed" (config is read-only and plain); the treatment of config as "protected by its signature" (it is protected by the path); the Fixed profile's "reviewed, signed document" (a reviewed document); "one signed document" for installation-wide settings; a regulated party's policy "signed by the party as well as the publisher" (two approvers); "a retired field in a signed config document" (a config document) |
| [0005](/decisions/0005-the-store/) | In "Configuration loading": the pinned publisher keys, the two signatures and `co_signs`, the second verifier (`GetSignedConfig`), "unsigned, badly signed" as a refusal, the cold start that takes the latest validly signed document and its residual, and the `seq` of the audit fact; in "The bootstrap file": the publisher keys with their `co_signs` and "the pin is the trust anchor of config"; in the consequences, "a signed document is not fresh at a cold start" |
| [0006](/decisions/0006-keys-and-sealing/) | In "Who may receive a wrap": the signed list, key@'s verification of the signature, the pinned publisher key and the sequence, the highest-sequence mark and the mark that is ahead of the store; in "The slot plan": the `KeyPlan` "signed by the publisher"; in "The token-signing key": the declaration "signed with a publisher key"; in "Floors in code": the signature, the pin and the mark of the `Boundary` |
| [0007](/decisions/0007-policy-and-sealed-grants/) | In "Cedar in a Rust actor": the signature check before parsing, and "the store verifies its signature"; in "A regulated party's policy": the two JWS signatures (two approvers on the source); in the consequences: the customer's signature on each change, and a signature that stops verifying holding back the snapshot |
| [0008](/decisions/0008-boundaries-and-tenants/) | In "Installation-wide settings": "one signed config document", "each store@ verifies the document" and the higher sequence number of a change |
| [0011](/decisions/0011-runtimes-and-installations/) | In "The local installation": "verifies them against a publisher key pinned in its bootstrap file" |
| [0021](/decisions/0021-clients/) | In "The client declaration": an installation client "delivered read-only as a signed document" (a plain document) |
| [0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/) | In "A person declares": the declaration "signed with a publisher key"; in "The declaration": the signed JWS under a publisher key, its verification under the publishers of the bootstrap file, the mark of the highest `seq`, `allow_unknown` as something the publisher signs, and the operator who signs where the publisher key lives; in "The tighten-only record": a declaration "signed with a publisher key"; in the consequences: the need for a publisher key |
| [0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) | In "What KV is": a store "declared in signed config" (plain config) |
| [0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/) | "The authority stays the publisher's signature": the authority is the path (the source's write path, or root on the node) |
| [0066](/decisions/0066-store-moves-onto-atooms-state-block-and-no-stored-item-moves/) | In "What moves, and what stays": signed config and `GetSignedConfig` among the mechanics the block takes; the row "Signed config" of the table of what sluis needs (pinned publishers with `co_signs`, the `seq` rule, the second verifier) |

## Consequences

- **There is no signing key, no pin and no publishing ceremony for configuration.** A change of configuration is a reviewed commit, and nothing signs it. No publisher key can be stolen, lost or rotated. The `publishers` block of the bootstrap file is IGNORED: configuration is no longer signature-checked, store@ uses no key of the block, and it says so in a warning at every start while the block is there. The key stays in bootstrap schema v1, so that a file of an earlier release is still read ([0004](/decisions/0004-the-data-model/)), and leaves with bootstrap v2.
- **The whole trust is the path, so the path must hold.** The branch protection and the two required approvers of the source, the read-only mounts, and the identity of each reader are now the control, not a second line behind a signature. A source that an attacker can write is the configuration authority. The generator tests that mount the directory read-only, and the user of store@ that cannot write it, are part of the guarantee.
- **A reader that must not rely on store@ reads the source itself.** key@ and the card driver do, and only they. A reader that is not given the source falls back on store@, as every other actor does.
- **There is no cryptographic evidence of who published a version.** The history of the source and the audit facts of a start and a reload, which name each document's digest, are the evidence.
- **A rollback of the source is accepted, and a rollback cannot loosen a revocation.** A source that serves an older document is believed until it serves a newer one, on every runtime, a function on Lambda included.
- **A removed revocation is loud.** `key.revocation.removed` and `sluis_key_revocation_removed_total` give a platform one thing to page on, and key@ keeps refusing the key.
- **It is a breaking change for operators.** The Go side is built: `--config-dir`, the read-only mounts, `kits/go/configpayload` in place of `kits/go/signedconfig`, no `--bootstrap` and no publishers list for key@. The documents of every installation are published as plain payloads, the publisher pins leave the bootstrap files, and the deploy scripts and the end-to-end harness stop signing.
- **The requirements that demanded signatures are rewritten.** REQ-KEYS-110, REQ-KEYS-111 and REQ-KEYS-112 and the store@ rows of the configuration loading of REQ-DATA are changed or withdrawn with the code, and the pages [Config documents](/reference/signed-config/) and the bootstrap file are rewritten.

## Roads not taken

- **Keep signing and drop only the sequence number.** The signature would still need keys, a pin, a ceremony and two verifiers, for a proof of who published bytes that the review of the source already gives.
- **Sign only a regulated party's policy and the revocation declaration.** Two document forms would need a verifier, a pin and a bootstrap file in key@ and in store@ for two documents. Two required approvers give the second-party control without a key, and a declaration can only tighten.
- **Keep a floor in key@'s state, on plain documents.** A floor needs a number that only an owner can raise. On a plain document the number is written by whoever writes the source, so it protects against nothing that the write path does not already stop, and a lost or restored state would stop the start.
- **Let key@ keep asking store@ for the documents.** A compromised store@ would again choose who receives a data key and which environment the floor reads. The read-only source is the reason key@ can trust what it reads.
- **A revoked key becomes valid again when its entry leaves the source.** A revert, a rollback or a stray edit would loosen the one control that must only tighten, and key@ would sign again with a key that a person declared compromised.
- **Check a ceremony signature on the revocation in key@.** It keeps a verifier, a pin and a key custody for one document, in the moment a compromise makes them hardest to use, and adds nothing to the path that already admits the declaration.

## Follow-ups

Done in the change that adds this record: store@ reads plain documents in atoom's trusted-source mode and ignores the `publishers` block of its bootstrap file, with a warning at start; the deploy scripts and the end-to-end harness publish plain documents and stop signing. Still open, tracked in [#2105](https://github.com/truvity/sluis/issues/2105):

- The retirement of `GetSignedConfig` from the store contract. It answers `failed_precondition` until a proto version allows the removal.
- The alert rule on `sluis_key_revocation_removed_total` in each installation's monitoring.
- The procedure of the key ceremony that produces a revocation, outside this repository.

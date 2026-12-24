# 0085 — KV is a package of its own, and its calls can be sent again

**Status:** Accepted
**Date:** 2026-12-24

Proposal: [issue #798](https://github.com/truvity/sluis/issues/798).

## Context

[0081](/decisions/0081-sluis-kv-speaks-a-contract-of-its-own-and-the-vault-subset-is-for-external-secrets/) gives `kv` a contract of its own. It does not say how the actor is packaged, nor what happens when a client loses an answer and sends the call again.

An actor that no package claims goes into `sluis-identity`, so every identity installation would install KV. And a repeat that arrives late can do harm: "delete the current version" sent twice hides a version that someone wrote in between.

## Decision

- **`kv` is in the package `sluis-kv`,** a module on the foundation like the others of [0013](/decisions/0013-release-train-packaging-and-distribution/). It is built on atoom's ports for the store, the keys and the audit log, as every actor is.
- **A write carries an idempotency key.** `Put` requires `request_id`; a repeat returns the first outcome, and the same key with other data is refused.
- **Every other change names the state it asks for,** so a repeat finds it done and changes nothing. A delete names its versions, and "the current one" is not offered.
- **A change can be tied to what the caller has read.** The metadata of a secret has an `etag`, and a change with `if_match` happens only while the secret still has it. It is required to destroy a whole secret and to change its settings.
- **An HTTP front uses the standard headers for the same things:** `Idempotency-Key`, `ETag` and `If-Match`.

## Consequences

- A host without KV does not install it, and the release has one more package.
- `sluis kv` reads the metadata before it destroys a secret or changes its settings, and before it deletes the current version. Its user needs the right to read metadata for that.
- KV stores an idempotency key only beside the version it made, and no outcomes of other calls.

## Roads not taken

- **`kv` in `sluis-identity`.** No new package, but each identity installation gets a service that it may not use.
- **An idempotency key on every change.** One rule for all calls. It stores an outcome for each call, and it does not stop two callers from overwriting each other's settings, which `if_match` does.

## Follow-ups

- The behaviour is tested when the actor is built ([#798](https://github.com/truvity/sluis/issues/798)).

# 0074 — On AWS a data key is a blob under one symmetric KMS key per installation, and is also wrapped for the backup recovery key

**Status:** Accepted
**Date:** 2026-12-20

Proposal: [issue #2115](https://github.com/truvity/sluis/issues/2115).

## Context

[0064](/decisions/0064-on-aws-a-data-key-is-wrapped-by-ecdh-to-a-kms-key-agreement-key/) wraps a data key by ECDH to a KMS key-agreement key on AWS, as on a card, and gives a boundary no symmetric KMS key. atoom then added a root layer to its key port ([atoom record 0048](https://github.com/truvity/atoom/blob/master/docs/decisions/0048-a-root-layer-encrypt-and-decrypt-with-an-encryption-context.md)): `Encrypt` and `Decrypt` with an encryption context, under one symmetric key per installation. The key service's log then names the tenant of each use, a key policy can put conditions on it, and the key rotates by itself.

A data key that is only a blob under that key can be opened by that key alone. If the key and its replica are lost, or the account that holds them, every sealed value is lost, backups included.

## Decision

- **On AWS a data key is a blob under one symmetric KMS key per installation,** made with `GenerateDataKey` and opened with `Decrypt`, through the root layer of atoom's key port.
- **The encryption context has five fields:** `domain`, `installation`, `scope`, `purpose` and `generation`. No personal data goes into it.
- **Every data key is also wrapped for the backup recovery key** ([0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)), on AWS as before. REQ-KEYS-100 stands.
- **A board is unchanged.** A data key is wrapped by ECDH P-384 for each card and for the backup recovery key.
- **A boundary on AWS needs 1 symmetric key and 5 asymmetric keys,** with one trust domain and one audit writer instance, as [0006](/decisions/0006-keys-and-sealing/) first counted them. The symmetric key is a multi-Region key with one replica in the installation's second region, and its automatic rotation is on. The signing keys stay single-Region keys.
- **A tenant whose wrapping key lives in its own account is an installation of its own,** as 0064 says, and its `key@` uses that account's symmetric key through `GenerateDataKey` and `Decrypt`, and the signing key through `Sign` and `GetPublicKey`.

This record partly supersedes [0064](/decisions/0064-on-aws-a-data-key-is-wrapped-by-ecdh-to-a-kms-key-agreement-key/). It replaces, on AWS, "One wrap method on every runtime", "Keys per boundary on AWS", "Residency of the key-agreement key" and "What the encryption context did, and what does it now", and in "A tenant with its own key in its own account" the key and the operations. What 0064 took out of 0006, 0010 and 0032 about the symmetric key holds again, with the context of five fields. 0064's section on the backup archive key stands.

## Consequences

- KMS records the tenant and the purpose of each data key that it opens, and a key policy can deny a use by its context.
- There are two ways to wrap a data key again: a blob under a root on AWS, and a wrap per card on boards. The recovery wrap has one format on both.
- The `seal` block does not yet make data keys under a root, or write a recovery wrap beside one ([atoom pull request 254](https://github.com/truvity/atoom/pull/254)). No AWS installation of v2 is built before it does.
- The recovery key opens every data key, and its use does not appear in the log of the symmetric key.

## Roads not taken

- **The blob alone, with the replica as the only loss protection.** It covers the loss of a region, and not a deleted key, a lost account or a policy that locks everyone out.
- **Keep the wrap of 0064.** One method on every runtime, but no tenant in the key service's log, no automatic rotation and one more asymmetric key.
- **A symmetric key per tenant.** The number of keys and policies grows with the tenants, and the context gives the same attribution on one key.

## Follow-ups

- The `seal` block's data keys under a root, with their recovery wraps ([#2115](https://github.com/truvity/sluis/issues/2115)).
- The pages that state how AWS wraps a data key and how many keys it needs ([#2115](https://github.com/truvity/sluis/issues/2115)).

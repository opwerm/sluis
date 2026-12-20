# 0064 — On AWS a data key is wrapped by ECDH to a KMS key-agreement key, as on a card, and a boundary has no symmetric KMS key

**Status:** Accepted; partly superseded by 0074
**Date:** 2026-12-04

Proposal: [issue #2040](https://github.com/truvity/sluis/issues/2040).

> **Superseded (in part) by [0074](/decisions/0074-on-aws-a-data-key-is-a-blob-under-one-symmetric-kms-key-and-is-also-wrapped-for-the-backup-recovery-key/).** On AWS a data key is a blob under a symmetric KMS key, and is also wrapped for the backup recovery key. Boards and the archive key are unchanged.

## Context

[0006](/decisions/0006-keys-and-sealing/) gives a boundary on AWS one symmetric KMS key: `key@` makes each data key with `GenerateDataKey` under it, with the encryption context {boundary, tenant, purpose}, and the baseline is 1 symmetric key and 5 asymmetric keys. On boards the same data key is made in software and wrapped by ECDH P-384 for each card's key-agreement key and for the backup recovery key. So sluis has two wrap methods, one per runtime.

The mechanics of sealing moved to atoom's `seal` block ([seal block](https://github.com/truvity/atoom/blob/master/blocks/seal/docs/seal-block.md), READ 2026-12-03, atoom v0.14.0). It has one wrap method: ECDH-ES on P-384 with an ephemeral key, HKDF-SHA384 over `domain | installation | scope | purpose | generation | recipient`, and AES key wrap (RFC 3394). It reaches the key store only through the key port's `Ecdh`, which the `awskms` driver serves with `DeriveSharedSecret` on a `KEY_AGREEMENT` key ([awskms layout](https://github.com/truvity/atoom/blob/master/key/awskms/docs/layout.md)). The key port has no call for `GenerateDataKey`. The maintainer settled on 2026-12-03 that atoom keeps that one method on every installation, AWS included, with tenants separated by seal scopes, and adds no symmetric KMS mode. sluis's scopes in the block are its tenants (empty for the boundary's own keys) and its KV stores.

This record partly supersedes 0006 and 0010. The parts it replaces:

- In 0006, "Key purposes": the bullet "A boundary's one symmetric KMS key is shared by all its data keys, each wrap under its own encryption context", and the words "(an encryption context under a key policy)" in the sharing test.
- In 0006, "Keys per boundary on AWS": the count "1 symmetric key and 5 asymmetric keys", the table row `Symmetric`, the bullet "The symmetric key's policy names `key@`'s role alone" as far as it names the symmetric key, the bullet "A data key is made with `GenerateDataKey` under the symmetric key", the bullet "KMS automatic rotation applies to the symmetric key", and in the archive bullet the words "`key@` calls `GenerateDataKey` under it for `exporter@`" and "does not change the baseline of 1 + 5".
- In 0006, "Where a tenant's keys live": the operations "Encrypt, Decrypt, GenerateDataKey" in the customer-account bullet, and that bullet's tenant as a tenant of a shared installation: such a tenant is an installation of its own (below). The bullet "Moving a tenant into a customer account re-wraps its keys under the customer's KMS key during the move" is replaced by the move below.
- In 0006, "Data keys": "On AWS it is made by `GenerateDataKey` under the boundary's one symmetric key".
- In 0006, "DataKeyWrap": the bullet "On AWS there are two wraps" and the diagram's node "AWS: GenerateDataKey ciphertext".
- In 0006, "Rotation": "The symmetric KMS key uses KMS automatic rotation".
- In 0010, "The archive key": the bullet "On AWS key@ calls `GenerateDataKey` for exporter@", and in "Residency" the words "the replica of the boundary's symmetric key" and the sentence "Only the symmetric key is replicated, for loss protection".
- In [0032](/decisions/0032-customer-identity-installations/), "Moving": rule 6, "A move into a customer account re-wraps the tenant's keys under the customer's KMS key in the same step and changes nothing else".

Everything else in 0006, 0010 and 0032 stands: five data keys per tenant and four per boundary, the purposes, the signed list of recipients, the cache, erasure by deleting wraps, the backup recovery key, the archive format, and the other rules of a move.

0006 pointed at [0062](/decisions/0062-a-revocation-declaration-reaches-key-through-one-admin-path-per-runtime-and-no-signer-relays-it/) in its status line, and 0032 at [0051](/decisions/0051-exchange-targets-resource-clients-only-and-policy-decides-who-gets-what/). Both are still superseded in the parts those records name. The status line holds one record number, and it now names this one.

## Decision

### One wrap method on every runtime

- **A data key is made in `key@`'s memory and wrapped by ECDH P-384 for each recipient, on AWS as on boards.** On AWS the recipient is the boundary's KMS key-agreement key (`ECC_NIST_P384`, `KEY_AGREEMENT`); on a board it is each card's key in slot `9d`. Every data key is also wrapped for the backup recovery key ([0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)), so REQ-KEYS-100 is the same wrap on both runtimes.
- **Making a wrap needs only the recipient's public key.** A new tenant, a new generation and a rewrap cost no KMS call; opening a wrap costs one `DeriveSharedSecret`, on a cache miss only ([0006](/decisions/0006-keys-and-sealing/#the-cache)).
- **The KMS key-agreement key is a recipient of the `KeyPlan`** like a card: its id is the RFC 7638 thumbprint of its public key, and `key@` wraps to it only because the signed list names it ([0006](/decisions/0006-keys-and-sealing/#who-may-receive-a-wrap)).
- **The key policy of the key-agreement key names `key@`'s role alone** for `kms:DeriveSharedSecret`, as the signing keys' policies do for `kms:Sign`; the control-plane rule of 0006's "Rotation" applies unchanged.

### Keys per boundary on AWS

A boundary on AWS needs **6 asymmetric keys and no symmetric key**, with one trust domain and one audit writer instance: the key-agreement key (P-384, wrapping), the token-signing key, the X.509 intermediate (with the PKI add-on), the SSH user CA and the SSH host CA (P-384 each), and the audit log's P-256 key. Each further trust domain adds one P-384 key and each further writer instance one P-256 key, as before.

### Residency of the key-agreement key

- **The key-agreement key is a multi-Region key, with one replica in the installation's second region,** the region that [0010](/decisions/0010-backup-and-recovery/#residency) already declares for the copy of the archive. It takes the place of the symmetric key as the one replicated key, for loss protection ([principle 2](/principles/)), and the region guard refuses a replica in any other region. The replica's key policy names `key@`'s role alone for `kms:DeriveSharedSecret`, as the primary's does. The signing keys stay single-Region keys, as 0010 says.
- **AWS documents it.** The AWS KMS Developer Guide's [key type reference](https://docs.aws.amazon.com/kms/latest/developerguide/symm-asymm-compare.html#special-features-table) marks `DeriveSharedSecret` as supported on multi-Region keys, "Valid only when `KeyUsage` is `KEY_AGREEMENT`", and lists `ReplicateKey` as valid for asymmetric `KEY_AGREEMENT` keys; its [multi-Region keys page](https://docs.aws.amazon.com/kms/latest/developerguide/multi-region-keys-overview.html) lists asymmetric KMS keys among the types a multi-Region key can be (read 2026-12-04). That a replica opens a wrap made for the primary rests on "Primary and replica keys don't differ in any cryptographic properties" on the same page; the restore drill ([0010](/decisions/0010-backup-and-recovery/#the-drill)) opens one through the replica. One page disagrees: the `CreateKey` API reference lists the multi-Region key types as symmetric encryption, HMAC, asymmetric encryption and asymmetric signing keys, and leaves key agreement out. The developer guide is explicit, so this record follows it. The first creation of a multi-Region key-agreement key settles it; if AWS refuses, the key stays single-Region and the backup recovery key's wrap is the only copy outside the region until this record is amended.
- **The backup recovery key's wrap stays,** so a data key is still recoverable when both regions' copies of the key-agreement key are lost.

### A tenant with its own key in its own account

- **A tenant whose wrapping key lives in its own AWS account is an installation of its own.** Its key-agreement key, in that account, is the recipient that the installation's `KeyPlan` names, and that installation's `key@` uses it cross-account through `DeriveSharedSecret` and `GetPublicKey`, and the tenant's issuer signing key through `Sign` and `GetPublicKey`, and through no other operation (REQ-KEYS-068). The rest of 0006's "Where a tenant's keys live" stands: no long-lived credential for the account, a lost grant fails closed, and deleting the key shreds the tenant's data and evidence.
- **atoom's `seal` block needs no change.** It keeps one recipient list per installation, and every scope of an installation is wrapped for that one list.
- **Moving a tenant into a customer account is a move to an installation of its own,** under the rules of [0032](/decisions/0032-customer-identity-installations/#moving) for a move to another installation: the issuer host and every subject stay, and the tenant's keys are wrapped for the new installation's recipients.

### What the encryption context did, and what does it now

| The symmetric key gave | Lost | What holds it now |
|---|---|---|
| A wrap bound to {boundary, tenant, purpose} by the KMS encryption context | KMS no longer sees which tenant or purpose a wrap is for | The HKDF info of the wrap binds the installation, the scope (the tenant, or `-`), the purpose, the generation and the recipient: a wrap moved to another scope, purpose or generation derives another key and does not open. The envelope also binds the address ([0006](/decisions/0006-keys-and-sealing/#seal-and-open)) |
| A CloudTrail event per data-key open, carrying {boundary, tenant, purpose} | A `DeriveSharedSecret` event names the key and the caller, not the tenant | `key@`'s audit facts, which name the tenant and the purpose of a seal, an open and a refusal; CloudTrail still shows each KMS use by `key@`'s role and nobody else's |
| A key-policy condition on the encryption context for each use (REQ-ISO-069) | No KMS-side condition per use, tenant or purpose: `DeriveSharedSecret` takes no context | `key@`'s rules per actor, purpose and scope, and the grant check for `data` and `evidence` ([0007](/decisions/0007-policy-and-sealed-grants/)); the key policy names `key@`'s role alone, which is the only principal the condition ever narrowed |
| KMS automatic rotation of the wrapping key | No automatic yearly rotation | Rotation by a new key-agreement key: added to the `KeyPlan` as a recipient, every data key rewrapped for it (`Rewrap`), then the old key's wraps deleted and the key retired, as a card is replaced ([0006](/decisions/0006-keys-and-sealing/#rotation)). The data keys rotate by generation as before |

### The backup archive key on AWS

- **The archive key is wrapped by ECDH P-384 on AWS too,** for the key-agreement public keys named in the `BackupPlan`: the restore role's dedicated KMS key-agreement key, which may live in another account and which only the restore role may use, and the backup recovery key. `key@` gives `exporter@` public keys only, so the backup job wraps without being able to unwrap, as on boards ([0010](/decisions/0010-backup-and-recovery/#the-archive-key)).
- **An archive of one runtime restores on the other with no rewrap** when its plan names the target's restore key, because both runtimes now wrap the same way. A board archive that names only board keys still needs the backup recovery key's rewrap.

## Consequences

- One wrap method, one code path and one set of test vectors for every runtime; the `awskms` driver needs only the key port, and sluis needs no AWS-only branch in `key@`.
- A tenant and a generation cost no KMS call to create; only a cache miss calls KMS. `DeriveSharedSecret` is an ECC operation, and the ECC request quota is shared with token signing in the account and Region ([0037](/decisions/0037-capacity-is-measured-before-it-is-promised/#the-key-service-from-lambda)), so cache misses and signatures now draw on one quota (UNVERIFIED that `DeriveSharedSecret` counts against that quota; the capacity spike checks it).
- KMS stops being a second witness of which tenant's key is opened; `key@`'s audit facts are the only per-tenant record of it. A compromised `key@` already yielded its cached data keys and the use of KMS ([0006](/decisions/0006-keys-and-sealing/#consequences)), so the reach of a compromise does not grow.
- Rotation of the wrapping key becomes an operator step with a rewrap pass, not a setting; principle 3's event rule applies to the KMS key as to a card.
- The region rule of [0010](/decisions/0010-backup-and-recovery/) keeps one replicated key: the key-agreement key replaces the symmetric key in the second region, and the region guard names it.
- A customer that wants its own key in its own account costs an installation: its keys, its store and its issuer, as any installation ([0008](/decisions/0008-boundaries-and-tenants/)). A shared installation never wraps one of its tenants for a key outside its own `KeyPlan`.

## Roads not taken

- **Keep `GenerateDataKey` under one symmetric key on AWS.** Two wrap methods, an AWS-only path in `key@` and a call the key port does not have; atoom declined the mode on 2026-12-03.
- **A symmetric KMS key per tenant, or per tenant and purpose.** It brings back the context's per-tenant trail at the price of a KMS key and a policy per tenant, which 0006 already refused.
- **`Encrypt` and `Decrypt` of a software data key under a symmetric KMS key, beside ECDH.** Still a second method and a symmetric key in the baseline, for an audit trail that `key@`'s facts give.
- **A single-Region key-agreement key, with the backup recovery key's wrap as the only loss protection.** A lost region would then need the operator's recovery step in the anchor account ([0006](/decisions/0006-keys-and-sealing/#the-backup-recovery-key)) before `key@` could open any data key; a replica in the declared second region lets `key@` open them as it does every day, and AWS supports it for `KEY_AGREEMENT` keys.
- **A recipient list per scope in atoom's `seal` block.** One shared installation could then wrap one tenant's keys for that tenant's own key-agreement key, but every installation would carry a second wrap shape, and atoom keeps one wrap shape on every installation (atoom record 0040).

## Follow-ups

- The requirements that follow, rewritten for this record: REQ-ISO-068, REQ-ISO-069, REQ-KEYS-049, REQ-KEYS-050, REQ-KEYS-051, REQ-KEYS-068, REQ-KEYS-070 and REQ-BACKUP-018, with the key registry (`docs/architecture/keys.yaml`), the region guard's list of replicated keys and the pages that state the AWS baseline. [#2040](https://github.com/truvity/sluis/issues/2040).

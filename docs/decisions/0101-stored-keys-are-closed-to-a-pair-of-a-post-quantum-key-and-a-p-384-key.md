# 0101 — Every key that sluis stores is closed to a pair of a post-quantum key and a P-384 key

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-27

Proposal: [issue #1029](https://github.com/truvity/sluis/issues/1029).

> **Amended 2026-12-28.** Under "Moving an installation": the rewrap pass only adds wraps, so the older ones would stay for ever. A switch of the `KeyPlan`, `remove_unlisted_wraps`, lets key@ delete the wraps for recipients that the plan does not list. key@ deletes one only when every listed recipient has a wrap and the node has opened its own listed wrap and one of its own of the same form as the one to delete, with the same key in both. There is no way back except an archive. What was copied before stays open to whoever breaks P-384, and the data keys are the same after the move. So an installation for real secrets starts with new data keys and with pairs, and does not move to them ([the steps](/operations/pairs/#delete-the-older-wraps)).

> **Amended 2026-12-28.** Under "Moving an installation": both steps are done with one change, and no version in between is released. The last test installation has moved to pairs, and it was restored with pairs after its board had lost its data and its keys. So sluis now makes and opens the form of the pair only. A plan with P-384 keys alone and an archive of the older form are refused by name. An older wrap in a store is counted and left as it is, and a restore leaves out the ones that an archive holds. In the note above, the second comparison is gone: key@ deletes only wraps for pairs, and opens its own listed wrap first. An archive or a store that holds only the older form is opened with a build from before this change ([what is left of the older form](/operations/pairs/#what-is-left-of-the-older-form)).

> **Amended 2026-12-30.** Under "The pair" and "Who may receive a wrap": a wrap of a data key now also proves which pair made it, in atoom's form `atoom-key-pair-proven-v1`. From now on:
>
> - **key@ opens a wrap only when a pair in `node_keys` of the `KeyPlan` made it.** The label of the maker in the store only chooses one of these pairs. The form is fixed in the code.
> - **The id of a wrap ends with the recipient and the maker,** so no two boards write at one address. One item more for each data key, with neither in its id, is written with the first wraps, all or none. Two boards that make the same key at once meet there. Erasing a data key deletes this item first.
> - **Each board has a wrap that it made for itself,** and makes one for each recovery key. It deletes the wraps that others made for it once its own opens. So a board can leave the plan, and no data key is lost with it.
> - **Every item of a data key has a check that only a holder of that key can make:** HMAC-SHA-384 under the data key over what the item says and where it is. The item with neither recipient nor maker so says which key it is. A board compares the check of each item, also of a wrap for a recovery key, which it cannot open itself. It makes anew an item of its own that is not as it made it, and the audit log says so. A wrap that holds another key than the item says is never used. `least_generations` of the `KeyPlan` says which generation of a key is too old to seal under.
> - **The keys that sign tokens must be in the slot map too.** The programs that read the signing ring take from it only the keys that the `KeyPlan` lists.
> - **A wrap by a recovery pair is opened only during a restore,** when the operator names that pair on the node ([0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/)).
> - **The wrap of an archive key keeps the first form.** The restore compares the archive's SHA-384 with the audit log, which says who made it.
>
> A wrap of the first form is counted and left as it is, and nothing opens it. There is no move: an installation of a build from before starts new. A data key whose wraps are gone comes back from a backup.

> **Amended 2026-12-30 by [0112](/decisions/0112-a-stolen-board-is-withdrawn-by-one-declaration-and-only-the-keyplan-deletes-its-wraps/).** Under "Who may receive a wrap": while the `KeyPlan` still lists a board that was withdrawn, it gets no wrap, and no wrap that it made for another board is opened.

> **Amended 2026-12-31 by [0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/).** `least_generations` of the `KeyPlan` also names purposes and tenants, not only a KV store or a key of a program (planned).

## Context

sluis stores keys only closed: each data key is wrapped for the card of each board and for the backup recovery key ([0006](/decisions/0006-keys-and-sealing/#datakeywrap)), and each backup archive has a key of its own that is wrapped the same way ([0010](/decisions/0010-backup-and-recovery/)). All these wraps use ECDH on P-384 and nothing else.

A large quantum computer would open such a wrap. None exists today. But a copy of the store or of an archive that is stolen today can be kept until one does, and it would then give every data key it holds. Changing the wraps later does not help that copy. Tokens and signatures do not have this problem, because they are short-lived or can be made again.

Two things make now the right time:

- **No installation keeps real secrets with this version yet.** Today the change costs a new key for each board. Later it also leaves old copies that the change does not reach.
- **The block exists.** atoom 0.34.0 has `key/pair`, a small key closed to an ML-KEM-1024 key and a P-384 key together, for Go and Rust, with shared test vectors ([the form](https://github.com/opwerm/atoom/blob/master/key/pair/docs/README.md)). It was tried with the P-384 half in a real card.

## Decision

### The pair

- **Every wrap of a data key and of an archive key is made for a pair,** in atoom's form `atoom-key-pair-v1`: ML-KEM-1024 and ECDH on P-384. Both must be broken to open the wrap. If ML-KEM turns out to be weak, a wrap is still as strong as it is today.
- **The name of the form stands beside each wrap,** in a new field `form` of `DataKeyWrap` and as the `method` of a recipient in an archive. The form is bound into the wrap too, so a wrap of one form never opens as another.
- **What a wrap is bound to does not change:** the boundary, the tenant or the KV store, the purpose, the generation and the recipient.
- **One wrap grows** from about 140 bytes to about 1.7 KB. An installation has a few wraps for each tenant and each recipient, so the store hardly grows. The archive format allows 1,024 bytes for the sender's part today and must allow 1,665.

### The two halves on a board

- **The P-384 half is the key in slot `9d` of the board's card,** as today. Opening a wrap takes one operation of the card, as today.
- **The ML-KEM half is a software key that `key@` makes on the board at its first start,** because no card of ours can hold one. `key@` keeps it as a file that only its own user can read, and holds it in locked memory.
- **It never leaves its board.** It is never in the store, in an archive, in a log or in a message to another board. So a stolen copy of the store or of an archive holds neither half.
- **The file is not a secret that protects a stolen board.** Whoever takes the whole board has this file, and then the card and its PIN protect the wraps, as they do today.
- **A board that loses the file is a board that lost its card:** it gets a new pair, and another board wraps every data key for it. The same steps are used as for a new card.

### Who may receive a wrap

- **The `KeyPlan` names a recipient by both halves.** It holds both public keys of each recipient, and the id of the recipient is atoom's label, a SHA-256 over both. A changed half is another recipient, so nobody can swap the ML-KEM half behind a known P-384 key.
- **The `check` command of a node's `key@` prints both public keys** for the `KeyPlan`. The card proves by its attestation that the P-384 half was made in it. Nothing can prove this for the ML-KEM half, so the operator takes it from the board over the same authenticated connection.

### The backup recovery key

- **It is a pair too,** and both private halves are held outside the installation ([REQ-KEYS-056](/requirements/keys/#REQ-KEYS-056)). A recovery key in a file holds both halves under one passphrase. A recovery key on a card has its P-384 half in the card and its ML-KEM half in a file or on paper beside it.
- **More than one recovery key stays possible.** Each opens every wrap alone.

### Algorithms

- **[0006](/decisions/0006-keys-and-sealing/#algorithms) gains ML-KEM-1024 (FIPS 203) and what it needs, SHA3-256 and SHAKE256 (FIPS 202).** They are approved algorithms, so this is no named exception. The way the two secrets become one is from a draft of the IETF (`draft-ietf-hpke-pq-05`), and is not final.
- **When the draft changes, atoom gives the new form a new name.** sluis then makes wraps of the new form, keeps opening `atoom-key-pair-v1`, and wraps every data key again. The keys themselves stay, because both are keys of finished standards.
- **The libraries are Go's own `crypto/hpke` and, in Rust, atoom's crate over `aws-lc-rs`.** The crate `ml-kem` is not used, because nobody has audited it.

### Moving an installation

- **There are only test installations, so the older form does not stay.** One version of sluis makes wraps of the new form only and still opens the older one, so that a test installation can wrap its data keys again. The version after it refuses the older form, before any installation keeps a real secret.
- **An archive of the older form does not open with that later version.** Those archives hold test data only.

### On AWS

- **A data key there is closed by a symmetric key of the key service,** which a quantum computer does not open in this way. The second wrap, for the backup recovery key, is made for a pair as on boards.

### What this does not change

- **Signatures stay P-384:** tokens, certificates and logs. A signature is attacked only while somebody still trusts it, and it can be made again with another key.
- **The PIN release stays as it is.** It closes the PIN to a one-time P-384 key for a few minutes. A PIN that is read years later opens nothing without the card.
- **Connections stay as they are.** The TLS libraries choose their own key exchange.

## Consequences

- A stolen copy of the store or of an archive stays closed, also for a later quantum computer.
- Every board gets a new recipient id, and the `KeyPlan` of each installation changes once.
- A board now has one key outside its card. It adds nothing for a thief of the board, and losing it costs a rewrap.
- An archive can no longer be opened with a standard P-384 tool alone. The form is on one page, a reader was written from that page alone, and atoom has a program that opens such a key.
- A backup is only as good as the custody of both halves of a recovery key: a rehearsal must open an archive with the kept halves, not with copies.
- [REQ-KEYS](/requirements/keys/) and [REQ-BACKUP](/requirements/backup/) get rows for the pair, the place of the ML-KEM half and the refusal of the older form when it is built.

## Roads not taken

- **Stay with P-384 until the draft is final.** The change is cheap only now, and a stolen copy does not wait. The part that may still change is how the two secrets are joined, not the keys.
- **ML-KEM alone.** It is young. A mistake in it or in a library would open everything, and no card holds such a key, so a board's wraps would no longer need its card.
- **ML-KEM-768 with X25519, as the file format `age` uses.** X25519 is outside the approved set, and no slot of our cards would take part.
- **Close the ML-KEM half to the card.** It would then be exactly as weak as P-384 against a quantum computer, for whoever has the file. The file gives nothing without the store.
- **Keep the ML-KEM half in the store or in the backup, so that a lost file needs no rewrap.** Then one stolen copy would hold it, and the pair would protect no better than P-384.
- **Keep opening the older form for ever.** Nothing would show that an installation still depends on it.

## Follow-ups

- `DataKeyWrap.form`, both halves in the `KeyPlan`, the file of the ML-KEM half, and wraps and archives in Go and Rust: planned, before stage 7 of the [roadmap](/roadmap/).
- A restore rehearsal with a recovery key that is a pair, one time with both halves in a file and one time with the P-384 half in a card: planned with the above.
- When the IETF draft is final: a wrap in the final form, and an end to `atoom-key-pair-v1` for new wraps.

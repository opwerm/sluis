# 0093 — sluis keeps keys for other programs behind atoom's seal contract, and signs nothing for them

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-26

Proposal: [issue #2117](https://github.com/truvity/sluis/issues/2117).

> **Amended 2026-12-28.** Agreed with the library that calls it. The scope of a key on the wire is `<program>.<key>`, and neither part may hold a dot, because the scope of atoom's seal contract takes only letters, digits, `.`, `_` and `-`, 1 to 128 of them. One request is at most 64 KiB, and the library checks that before it sends. While the actor starts, while its keys are locked and while the audit log cannot take a record, it answers `unavailable`, so that a program waits and asks again.

> **Amended 2026-12-29 by [0110](/decisions/0110-the-actor-programs-serves-the-keys-of-other-programs-on-the-one-tcp-port-of-an-actor/).** The actor is named `programs`. Its port, its configuration, its answers and its limits are written there. A key is named `<program>.<key>` everywhere, not only on the wire.

## Context

A program that encrypts its own data needs a key that is not stored beside that data. In a cloud, a key service holds it. An installation on boards has no such service, although `key@` already does this work for sluis itself: its keys are locked by a key on a card ([0006](/decisions/0006-keys-and-sealing/)).

Two records close this road today. [0009](/decisions/0009-export/) rules out a general secrets engine with transit, and [0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) keeps transit out of KV. A separate product beside sluis would need the same card, the same store and the same backup, and a card has one holder on a board.

A program may need its key when nobody can sign in, for example after a power cut. So this service must need less than the rest of sluis to start.

## Decision

### What a program gets

- **Two calls: `Seal` and `Open`.** A program locks a small value and opens it again. One `Open` takes several values, so that a program with many small files does not make a call for each. The key never leaves `key@`.
- **A program with large files makes the key of each file itself** and has only that key locked here. sluis never sees the file.
- **No signing.** A signature speaks for somebody, so each kind of signature needs a decision of its own.
- **The interface is the `Seal` and `Open` of [atoom's seal contract](https://github.com/opwerm/atoom/blob/master/blocks/seal/docs/seal-block.md),** served over TLS. A program that already uses atoom's block changes its driver and not its code. The other calls of the contract are refused, except `Capabilities`, which shows a program its own names only.
- **More calls come only when a program needs them:** a data key for the program itself, or the public half of a key pair. A small part of Vault Transit comes later as a second front with no rule of its own, for tools that cannot use the contract: SOPS, the secrets provider of Pulumi and the auto-unseal of OpenBao. It is built after the first cutover from v1, and only once a spike shows that the three work with it.
- **KV stays what it is.** KV gives a secret out. This service never gives out the key that it keeps.

### Who may use which key

- **A key is named `<program>/<purpose>`** and belongs to one program. Two programs never share a key.
- **The name and the full address are part of what is sealed,** so a name never changes. `Open` refuses a value that is presented under any other address.
- **`policy` decides every call,** from the program, the call and the key's name, with actions and a resource type of their own in the schema. The fixed rule of `key@` says only which part of sluis may use these keys at all. Neither check is enough alone ([0007](/decisions/0007-policy-and-sealed-grants/#two-independent-checks)).
- **A key is made at the first `Seal`,** and only for a name that the configuration lists for that program.
- **The program is known by its proof, never by what it says.** The first proof is the ServiceAccount token of its pod (`k8s-sa-token`, [0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange)), made for an audience of this service only and valid for an hour at most.
- **Plain configuration lists each program, its keys and the calls it may make.** One program may have several identities with different calls: one that may only seal, and one that may only open. An identity that is not listed is refused before any key is made.
- **Every call is an audit fact,** as in KV. A call that cannot be recorded fails. No record holds a value or a key.

### Where it runs

- **`key@` stays the only user of the card,** and it stays without a network.
- **A work actor of its own serves the programs.** It holds no key and is neither KV nor a part of sign-in. It checks the proof, asks `policy`, and calls `key@` with the sealed grant, as KV does. `key@` checks that the grant names the key and the call.
- **Each key is a data key with a purpose of its own, `program`,** and the key's name as its scope, as a KV store has ([0086](/decisions/0086-the-wrap-of-a-kv-stores-key-has-the-store-as-its-scope/)). It is wrapped for every board and for the backup recovery key, and it is in the backup.
- **There is no second wrapping key on the card.** Two would be needed if two programs used the card, because a card does not know whose key it opens. Here `key@` is the only one, and each wrap is bound to its purpose and its scope.

### What it may need to start

- **The boards, their store and an unlocked card are enough.** The service works while sign-in, the console, the cluster's API and the internet are down.
- **The proof is checked on the board,** against a file with the cluster's public keys, and not through `exchange`. The file takes several keys, so that a cluster can change its own.
- **The server certificate comes from outside the running installation,** so that a start never waits for a certificate that sluis itself must issue.
- **An update restarts `key@` only when `key@` changed,** and one board at a time, because a restart locks the card.

### What it asks of a program

- **Nothing that repairs sluis, its boards or its backup depends on a key from here,** and neither does the audit log of the boards.
- **A program that cannot reach the service stops or waits.** It never makes a new key in place of one it cannot open.
- **A backup needs no service.** It is sealed to public recovery keys, and the program that writes it can open nothing.

### What this supersedes

- **[0009](/decisions/0009-export/), in part:** under "Roads not taken", the word "transit" in the general secrets engine. Dynamic secrets and leases stay closed.
- **[0022](/decisions/0022-workload-identity-and-host-enrolment/#proofs-and-the-exchange), in part:** a verifier of proofs may also run in the actor of this record, and not only inside `exchange`.
- 0047 stands. Transit stays out of KV.

## Consequences

- A program on boards can lock its data with a key that a stolen disk does not hold.
- The recovery key opens the keys of the programs too, without sluis running. Whoever holds it can read all of it.
- Whoever takes over the actor of this record can use the keys of every program for as long as they hold it, but none of sluis's own. Whoever takes over `key@` has everything on that board. A card protects the wrapping key, not the keys that are already open in memory.
- More programs stop when the boards stop, so the boards need a second one before a program with real data depends on them.
- `key@` gains a purpose and a scope, and the sealed grant a field.
- One more unit runs on boards with little memory. Its need is measured before it is built.

## Roads not taken

- **A product of its own beside sluis.** It needs the same card, store and backup, and two holders of one card need a third that shares it out.
- **Vault Transit first.** Three known tools could use it at once, but its paths and its key names would then decide the design for every program, and the three can keep their cloud key service until the cutover.
- **Keys through KV.** A program would read its key and keep it, and a taken key cannot be taken back.
- **Programs talk to `key@` directly.** The process that holds every key would then face the network.
- **A wrapping key on the card for the programs alone.** The same process would use both keys with the same PIN, so it protects little, and it takes one of the six spare slots. It can still be added later by wrapping the keys again.
- **The proof is exchanged for a sluis token first, as for KV.** Reading a disk would then depend on sign-in working.
- **No such service.** An installation on boards would keep a cloud key service only for this.

## Follow-ups

- Open: how a person's tool, such as SOPS on a workstation, proves who it acts for. It has no pod and no ServiceAccount token ([#2117](https://github.com/truvity/sluis/issues/2117)).
- Open: whether an existing key may be brought in once, by an administrator on the board, so that a program can move without encrypting its data again ([#2117](https://github.com/truvity/sluis/issues/2117)).
- Open: whether the programs' keys get a recovery key of their own, so that a person who recovers one program cannot open sluis. It is decided before the first real data ([#2117](https://github.com/truvity/sluis/issues/2117)).
- Open: whether a key pair may be of the post-quantum kind of the age file format, X25519 with ML-KEM-768. It would be one more named exception of [0006](/decisions/0006-keys-and-sealing/#named-exceptions), and its private half would still be wrapped with P-384 at rest ([#2117](https://github.com/truvity/sluis/issues/2117)).
- The requirement rows, the name of the actor and its limits are written before it is built ([#2117](https://github.com/truvity/sluis/issues/2117)).

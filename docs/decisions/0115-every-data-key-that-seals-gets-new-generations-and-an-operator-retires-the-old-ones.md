# 0115 — Every data key that seals gets new generations, and an operator retires the old ones

**Status:** Accepted
**Layer:** core
**Date:** 2027-01-01

Proposal: [issue #1366](https://github.com/truvity/sluis/issues/1366).

> **Amended 2026-12-31.** Under "New generations": a rotation by root on a node makes the first key of a tenant, without a grant, when `least_generations` of the `KeyPlan` has an entry for exactly that key, and in no other case. After a rotation of an `evidence` key, an archive taken before cannot be restored together with the audit log, which then holds records under a key that the archive does not have: the restore refuses it, so a backup is taken and verified after such a rotation.

> **Amended 2026-12-31.** Under "Retiring a generation", as built in key@: the higher generation that opens on the node has to be at or above the least one of the `KeyPlan`, so that the node seals under it afterwards. Every node of the `KeyPlan`, those that are withdrawn aside, has to have made itself a wrap of a higher generation, at or above the least one: a node that cannot open one goes on sealing under the old generation. A node that is gone holds the retirement back until it leaves the plan. The item of a data key records when it was made only on a node whose clock the kernel holds to be synchronised, and only such a node retires. The wait counts from the latest of two times: when the lowest higher generation that says so was made, and, for each of those nodes, when it made itself the wrap of the lowest higher generation that it has, so that a node that takes the new key late starts the wait again. A node writes that time only with a synchronised clock, or at a later pass; while one is missing, nothing is retired, and `compromised` does not ask for it; a time before 2026 or after the node's clock does not count. Where the table says 1 hour, the wait is 2 hours, twice the longest time that a node holds a key in its cache. `compromised` skips the wait, the wraps of the other nodes and the clock, and the answer and the audit fact name the nodes that were behind; it also goes on while the spool of the audit transport is full, and the list of a restore can then miss it. **No generation is retired while any node runs an older release:** what it writes would be lost. For `data`, `credential`, `secret` and `program` the request has to say that the values were sealed again (`values_moved`); key@ takes that word, also for person records and passkeys. The word rests on the operator's own check of every kind of record under the key: a run that seals some kinds again does not cover the others, has to report nothing changed and nothing unreadable, and a second run after the wait has to change nothing. A restore from an archive lists the generations that were retired after it.

> **Amended 2026-12-31.** Under "Consequences", "a tenant's `data` and `credential` are rotated and not retired": `sluis key retire` takes them too, on the operator's word `values_moved`. It is the operator who must not give that word while a record may be under the old generation. Until the re-seal is there that is the case wherever such a record was written, and the old generation then stays.

> **Amended 2027-01-01.** The re-seal is there: `sluis persons rewrap` seals again the holds, people, upstream links and names under `data`, and the passkeys under `credential`, of one tenant. Give `values_moved` for these only after a run, made when the wait is over and with the generation flags, that ends with exit 0 and seals nothing. The run covers only the kinds that it names: a kind that code starts to write under one of these keys is added to it before a generation is retired. Nothing seals the boundary's own `data` key again.

## Context

A data key has numbered generations. Today, of the keys that seal, only the key of a KV store and a key of a program use more than the first: every other one seals under generation 1, and `sluis key rotate` takes a store or a program only. No command retires a generation of a data key.

**So a leaked data key stays in use.** Whoever has one keeps what it gives: the values under it are not private from them, and for `grant`, `cookie` and `chain` sluis cannot tell what they made from what it made. A new generation of a store's or a program's key protects what is sealed afterwards, and the old one stays open. New boards or new wraps do not change a data key ([0112](/decisions/0112-a-stolen-board-is-withdrawn-by-one-declaration-and-only-the-keyplan-deletes-its-wraps/)).

[0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#data-keys) says what a declared compromise of a data key does. Its declaration of a generation is not built. It gives the re-seal to `key@`, but `key@` has no access to the items that the values are in ([0096](/decisions/0096-key-lists-the-tenants-that-hold-data-key-wraps-so-that-a-new-recipient-reaches-every-one/)).

## Decision

### New generations

- **Every data key that seals is used at its newest generation:** `grant`, `cookie`, `chain`, `data`, `credential`, `evidence`, `secret` and `program`. An older one opens what it sealed. The rules of [0112](/decisions/0112-a-stolen-board-is-withdrawn-by-one-declaration-and-only-the-keyplan-deletes-its-wraps/#how-far-a-generation-may-be-above-the-one-below-it) for how far a generation may be above the one below it hold for all of them.
- **`sluis key rotate` takes a purpose,** with a tenant for a tenant's key, one tenant for each call. `least_generations` of the `KeyPlan` names purposes and tenants too.
- **`mac` and `pseudonym` are left out.** `mac` gets no new generation in place, and the generation of `pseudonym` is its month. Neither is rotated or retired by these commands.
- **Every node runs this before the first such rotation.** An older release goes on with generation 1.

### Retiring a generation

An operator retires one generation with a command. `key@` deletes the item that stands for it, then its wraps. It refuses unless all of this holds:

- it is the lowest generation there is, and a higher one opens on this node;
- `least_generations` of the `KeyPlan`, a reviewed change, is above it;
- the wait has passed since a higher generation was made. For that, the item of a data key records when it was made; an item without the time does not count, so a generation that an older release made may need one more rotation.

| Data key | Wait | Before the operator retires |
|---|---|---|
| `grant` | 1 hour | Nothing: a grant lives a minute |
| `cookie` | 25 hours | Nothing: what it seals lasts a day at most |
| `chain` | 90 days and 1 hour | Nothing: no chain outlives 90 days |
| `data` of the boundary | 30 days and 1 hour | Nothing is sealed under it yet; its first writer brings a re-seal |
| `data` of a tenant, `credential` | 1 hour | The re-seal moves nothing |
| `secret` | 1 hour | `sluis kv rewrap` moves nothing |
| `program` | 1 hour | The program has sealed its values again |
| `evidence`, `mac`, `pseudonym` | never retired | |

**`key@` cannot see whether a value still uses a generation.** A value that was not sealed again is lost when its generation is retired. The wait and the plan do not replace the last column.

**A compromise skips the wait** for `grant`, `cookie` and `chain` alone, with `--compromised`: what they protect ends at once, on purpose. It is a command of root on the admin socket, and it is audited. The other conditions hold. It is not the declaration of 0041, which stays planned. A node that did not take the command drops the key at its next pass, or when its cache entry ends.

### Who re-seals

**The actor that writes a value seals it again.** `signin` re-seals the person records and passkeys of a tenant when an operator asks, in pages, and a run can be stopped and repeated. `kv` does this for a store already, and a program for its own values. An actor that starts to write a durable sealed kind brings its re-seal with it. `evidence` is append-only and is never re-sealed.

## Consequences

- A data key can be replaced and then taken away, without loss where its values can be sealed again.
- A forced retire ends things: of `grant`, calls in flight fail once; of `cookie`, every browser session and sign-in in progress; of `chain`, that tenant's sessions, and agents need a new consent.
- The re-seal of person records needs an operator who can sign in. When sign-in itself is broken, there is no other way yet.
- A retire takes a change of the `KeyPlan` and a command, and many tenants mean many calls.
- A restore from an archive can bring a retired generation back. Retire it again.
- What was copied before a re-seal stays readable to whoever has the old key. What `evidence` already sealed stays so for its retention.
- The work is planned, in this order: the new generations and their rotation, then the retire, then the re-seal. An installation should have the first two, and the steps for an operator, before it makes its first real key. Until the re-seal is there, a tenant's `data` and `credential` are rotated and not retired.
- Against 0041 and 0006: `signin` re-seals, not `key@`; generations are `key@`'s own, not a block of atoom; `grant` is retired by the command, not by itself.

## Roads not taken

- **Retire by an automatic pass.** `key@` cannot see the values, and a wrong deletion comes back only from an archive.
- **Let `key@` re-seal.** It would need access to every sealed kind.
- **Take the wait for `chain` from the configured lifetime.** A lifetime that was lowered would leave older chains behind, and `key@` reads no configuration of sessions.
- **Retire `evidence` too.** It would destroy evidence that may have to be kept.
- **One call for all tenants.** One tenant for each call gives a clear answer and a clear error.

## Follow-ups

- The command that re-seals person records, the retire command and the operator's steps ([#1366](https://github.com/truvity/sluis/issues/1366)).
- Open: the declaration of a data key generation ([#1362](https://github.com/truvity/sluis/issues/1362)).
- Open: a count of seals and a metric, so that a key is replaced before its limit ([#1208](https://github.com/truvity/sluis/issues/1208)).
- Open: removing a generation that was passed over as too far ([#1366](https://github.com/truvity/sluis/issues/1366)).
- Open: an automatic re-seal after a key event, which [0047](/decisions/0047-kv-is-a-core-service-of-stores-that-no-tenant-owns/) expects for KV ([#1366](https://github.com/truvity/sluis/issues/1366)).

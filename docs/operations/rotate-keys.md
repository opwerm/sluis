---
title: Rotate and retire a data key
description: "Give a data key a new generation, move its values, name it in the KeyPlan, and after the wait delete the old one; the shorter way for a compromised key."
status: partial
---

A data key has numbered generations. A **rotation** makes the next one, which new values use. A **retirement** deletes an old one for good ([0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/)). Between the two, the values move.

The example on this page is the data key of the [KV store](/reference/cli/#the-key-value-store) `dev`, in the boundary `prod`. [The other keys](#the-other-keys) says what differs for them.

## When

- **A key may have leaked:** its value was on a board that was stolen, or in a place that was read by somebody who should not have. For `grant`, `cookie` and `chain` this is urgent, because whoever has the key can make values that are accepted: go to [A compromised key](#a-compromised-key).
- **A board was withdrawn.** [A stolen board](/security/incident-response/#a-board) says which keys to rotate.
- **As a habit,** as often as your own rules say. sluis starts no rotation by itself.

## 1. Update every node

Every node must run a release that seals under the newest generation, and one that can retire. **Retire no generation while any node runs an older release: what it writes would be lost.** `v0.1.0-alpha.1` seals at generation 1 for ever, and makes generation 1 again when it is gone. An older release also refuses a `KeyPlan` that [names a purpose](/reference/signed-config/#the-least-generation-of-a-key), and removes the time of its making from a key item that it rewrites.

A retirement also asks for a synchronised clock. Each node's clock must be synchronised (`timedatectl` says so) before the rotation, and on the node that retires.

**Take a backup and verify it** before the first retirement. Only an archive that was taken before brings a retired generation back.

## 2. Rotate

As root on one node:

```bash
sudo sluis key rotate --boundary prod --store dev
```

```text
store dev: generation 2 of its key is made. New values use it; sluis kv rewrap dev --generation 2 moves the older ones. Then set it in least_generations of the KeyPlan, so that no node goes back to an older one.
```

[`sluis key rotate`](/reference/cli/#sluis-key-rotate) has the refusals and exit 6. Do not go on before it ends with exit 0. When it says that the generation **does not say when it was made**, synchronise the clock of that node and rotate once more: no older generation can be retired by it.

## 3. Move the values

Wait a minute, until every node knows the new generation. Then, as a person whom policy allows `kv.rewrap` on the store:

```bash
sluis kv rewrap dev --generation 2
```

```text
store dev: 14 versions seen, 14 rewrapped, generation 2
```

It must end without an error.

**The `data` and `credential` keys of a tenant** hold the records of its people. As an operator of that tenant, with the generations that step 2 printed:

```bash
sluis persons rewrap --data-generation 2 --credential-generation 2
```

Give only the flag of a key that you rotated. [`sluis persons rewrap`](/reference/cli/#after-a-new-generation-of-a-data-key) seals the holds, the people, their upstream links and their names (`data`) and their passkeys (`credential`) again. **When it reports records as changed or unreadable, or ends with an error, do not retire yet.** It covers one tenant for each call, the one you signed in to, and not the kinds of record that no code writes yet.

Who moves the values of another key is under [The other keys](#the-other-keys).

## 4. Name the generation in the KeyPlan

```yaml
default:
  least_generations:
    - { store: dev, generation: 2 }
```

Have the change reviewed, and deliver it to every node. From now on no node seals this key under generation 1. A retirement is refused (`least`) until the node that it runs on has read the entry.

## 5. Wait

The wait counts from the time the new generation was made, or from the time the last node took it, whichever is later. It gives what was sealed under the old one, and every node that still used it, time to end. The waits are at least twice the longest time that a node holds a key in its cache.

| Key | Wait |
|---|---|
| A KV store, a key of a program | 2 hours |
| `grant` | 2 hours |
| `cookie` | 25 hours |
| `chain` | 90 days and 1 hour |
| `data` of a tenant, `credential` | 2 hours |
| `data` of the boundary | 30 days and 1 hour |

See where each generation stands, at any time:

```bash
sudo sluis key generations --boundary prod --store dev
```

```text
store dev: newest generation that this node opens: 2; least_generations of the KeyPlan: 2
generation 1  made 2026-12-31T09:00:00Z  can be retired from 2026-12-31T12:00:00Z
  wait until 2026-12-31T12:00:00Z
generation 2  made 2026-12-31T10:00:00Z
  the newest generation: it stays
```

**Every node of the `KeyPlan` has to have taken the new generation,** also one that is switched off. A node that has not may still seal under the old one, and `key generations` names it: `not every node has taken a newer generation yet`. Let it run, read the `KeyPlan` and open the new key, which takes about a minute. A node that is gone for good has to leave the `KeyPlan` ([A stolen board](/security/incident-response/#a-board), for one that was taken). **Stop sluis on a node before you take it out of the `KeyPlan`:** one that still runs can seal under the old generation, nothing checks it any more, and what it seals is lost with the retirement.

**The wait starts again when a node takes the new generation late,** because what it sealed until then is under the old one. It counts from the latest of the time the new generation was made and the times at which the nodes of the `KeyPlan` took it. A node that joins the `KeyPlan`, or gets a new pair, starts it again too. The list shows the date. Run step 3 again after that date.

A node whose clock was not synchronised then, or that ran an older release, has no time yet: the retirement is refused (`made-at`, and it names the node). It writes the time at a later pass, once its clock is synchronised, and the wait counts from there.

When the wait is over, **run the rewrap of step 3 once more.** A node that had not heard of the new generation can have written under the old one in the meantime. The run must end without an error, under generation 2, with `0 rewrapped`; `sluis persons rewrap` says `0 sealed again`, with no record changed or unreadable. When it moved something, run it again until it moves nothing.

## 6. Retire

First ask what would happen. It deletes nothing:

```bash
sudo sluis key retire --boundary prod --store dev --generation 1 --values-moved --dry-run
```

Then retire:

```bash
sudo sluis key retire --boundary prod --store dev --generation 1 --values-moved
```

```text
retire generation 1 of the key of store dev, in the boundary prod (made 2026-12-31T09:00:00Z)
GONE FOR GOOD: the item of this generation and every wrap of it, for every node and every recovery key. Whatever is still
sealed under generation 1 can never be read again. Only an archive that was taken before brings it back.
BEFORE: key@ cannot see whether a value is still sealed under this generation, ...
With --values-moved you state that no value that is still to be read is sealed under this generation. key@ does not check it.
  Rest it on what the BEFORE line asks for, not on the wait alone.
This cannot be taken back. Type store/dev/1 to go on: store/dev/1
asking key@ to delete it. When this command stops before it says how it ended, run the same command again, with the same flags
store dev: generation 1 is retired, 4 items deleted.
A restore from an archive that is older than this brings it back. Before you retire it again,
move its values again, until a run moves nothing.
```

**`--values-moved` is your statement, and nothing checks it.** For a store, and for the `data` and `credential` keys of a tenant, it rests on the last run of step 5: no error, the newest generation, nothing sealed again.

It asks for the key and the number together, as `TENANT/PURPOSE/N` for a key of a tenant, `PURPOSE/N` for another purpose, `store/NAME/N` and `program/PROGRAM.KEY/N`: here `store/dev/1`. A script has no terminal and gives `--confirm store/dev/1` in place of typing. When the command stops before it says how it ended, **run the same command again**: it deletes what is left.

**The audit fact `key.data_key.retire` means that a retirement was started:** it is recorded before the first deletion. It is finished when the command says `is retired`, and `sluis key generations` no longer lists the generation. A generation that is still listed, without a key item, stopped half way: run the same command again.

Generations are retired one at a time, the lowest first. `sluis key generations` shows what is next.

## After a restore

A [restore](/operations/restore/) from an archive that was taken before a retirement brings the retired generation back, also one that was retired because it was compromised. `store restore prepare` with the audit log lists them under `data key generations that were retired, which an older archive brings back`. **Each one has to be retired again, and not at once.** The archive can hold values under it, written before they were moved, and the times in the archive can let key@ ask for no wait. A retirement then deletes what the restore has just brought back.

1. **Move the values again** ([step 3](#3-move-the-values)) until a run moves nothing: for a KV store, a key of a program, and the `data` and `credential` keys of a tenant.
2. **Wait** as [step 5](#5-wait) says, counted from the restore, and run step 3 once more. A generation that was retired as compromised is the exception: retire it with `--compromised` without a wait, after step 1 where it applies.
3. **Retire it** ([step 6](#6-retire)).

A compromised retirement that was made while the spool of the audit transport was full can be missing from the list.

An archive from before the rotation has no higher generation either. The order is then: name a generation above the retired one in `least_generations` (step 4), rotate, move the values (step 3) until a run moves nothing, wait, run step 3 once more, and only then retire.

## A compromised key

For `grant`, `cookie` and `chain`, do not wait:

1. Rotate (step 2).
2. Name the new generation in `least_generations` on every node (step 4). For example `{ purpose: cookie, generation: 2 }`.
3. Retire with `--compromised`, which skips the wait, the check that every node has taken the new generation, and the check of the clock:

   ```bash
   sudo sluis key retire --boundary prod --purpose cookie --generation 1 --compromised
   ```

It first says **what ends for people**:

| Key | What ends at once |
|---|---|
| `grant` | Every grant under the old generation: a request under way with one fails, and is made again |
| `cookie` | Every browser session and sign-in under way: those people sign in again |
| `chain` | Every session of that tenant: those people sign in again, and their agents need a new consent |

Another node stops using the generation at its next pass over the wraps, at the latest when its cache ends (`cache_ttl` of the `KeyPlan`). A node that has not taken the new generation is named before and after: what it seals under the old one after the deletion opens nowhere, so let it take the new key, or keep it off.

It also goes on while the spool of the audit transport is full. The command then exits 1 and says that the audit fact is not durable: the generation is gone.

**First end the access of whoever had the key,** and of whoever can write the store: see [Incident response](/security/incident-response/).

`--compromised` is refused for every other key: what is sealed under it would be lost with the wait. Rotate it, move its values, and retire it after its wait.

## The other keys

Name the key with `--program-key PROGRAM.KEY`, or with `--purpose PURPOSE` and, for a tenant's key, `--tenant NAME`, in all three commands. In `least_generations` it is named [the same way](/reference/signed-config/#the-least-generation-of-a-key).

| Key | Who moves the values (step 3) | What `--values-moved` rests on |
|---|---|---|
| `grant`, `cookie`, `chain` | Nobody: they run out within the wait | Not asked |
| A KV store | `sluis kv rewrap` | The last run: no error, the newest generation, nothing rewrapped |
| A key of a program | The program seals its own again | The program's own confirmation |
| `data` of a tenant, `credential` | `sluis persons rewrap`, for the records of people and the passkeys of one tenant | The last run of step 5: exit 0, nothing changed or unreadable, nothing sealed again. And your own knowledge that no other kind of record is under the key: the command covers none that no code writes yet |
| `data` of the boundary | Nothing moves them today | That no value of the boundary is under it |
| `evidence` | Never moved | A generation of `evidence` is never retired |

A rotation of an `evidence` key asks exporter@ for a backup and says whether one is recorded. When it could not confirm one, ask again (`systemctl kill -s SIGUSR1 sluis-exporter@prod.service`) and run `just boards-key-check` until the warning `evidence-key-not-backed-up` is gone. Verify the archive: an older one cannot be restored together with the audit log ([how](/reference/cli/#sluis-key-rotate)). Do the same after you add a tenant: its first `evidence` key is made by its first use. `mac` and `pseudonym` get no new generation.

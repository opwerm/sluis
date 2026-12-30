# 0112 — A stolen board is withdrawn by one declaration, and only the KeyPlan deletes its wraps

**Status:** Accepted
**Layer:** core
**Date:** 2026-12-30

Proposal: [issue #1365](https://github.com/truvity/sluis/issues/1365).

> **Amended 2026-12-31 by [0115](/decisions/0115-every-data-key-that-seals-gets-new-generations-and-an-operator-retires-the-old-ones/).** Under "Consequences" and "Follow-ups": 0115 decides new generations for the other data keys. A command that removes a generation that was passed over stays open.

## Context

[0041](/decisions/0041-a-compromised-key-is-revoked-then-replaced/#boards) says that a stolen board is removed at once by a `KeyRevocation` item: `key@` makes no new wrap for it and deletes the wraps that it has. Two things about that are not right.

- **An item of the store does not say who wrote it.** A step that cannot be undone, such as deleting a wrap, must not follow from one.
- **The board still stands in the `KeyPlan`.** A reviewed change takes hours, and until then each new data key would get a wrap for the stolen board.

[0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/) lets a board leave the plan without loss: each board has a wrap that it made for itself, and a wrap proves which board made it. This record says what happens in the hours before that.

A second question belongs to it. After a withdrawal the operator rotates keys, and a rotation goes up from the generations that are there. The number of a generation only goes up and is never used twice, so there must always be room above it.

## Decision

### The declaration

- **A declaration may name nodes,** by the label of their pair, in `recipients`. `sluis key revoke --node NODE` writes it with every signing key of the node's slots, and delivers it on a board that is left ([A stolen board](/reference/cli/#a-stolen-board)).
- **Only a declaration is remembered:** from root on a node, or from the config source. The node that took it keeps the withdrawal, and writes its item again when the store lacks it.
- **It is refused** when it names the node that is asked or a recovery key, when no other node is left, and when a data key would be lost. Root can go on after the last one with a flag, and the audit fact says so. In the config source, which was reviewed, a loss is a warning. Which nodes are left is counted from declarations alone.
- **A data key counts as lost** when some node can open it now and none that is left could. Before the count the node makes the wraps that it lacks, for a minute at most. It also says how many of the lost keys have a wrap for a recovery key, because only those can come back.
- **Signing keys that the slot map does not list are named and not revoked.** The command shows those that the signing ring gives the node. A person decides about each.
- **A document with a refused node still revokes its signing keys.**
- **The audit fact is not lost.** It is kept in the node's state directory from before the declaration is taken until the audit transport has it, and is sent again under the same id.

### What follows from a withdrawal

- **From an item too, declared here or not:** no wrap is made for the node; no wrap is opened that it made for another node; it makes no data key; it gets no PIN and gives none. All of this ends when the item is gone, so an item that nobody declared costs service and never data.
- **When the store does not answer,** the operation is refused.
- **No wrap is deleted.** The reviewed `KeyPlan` does that, when it no longer lists the board and says `remove_unlisted_wraps`. This replaces "deletes its existing wraps" in 0041.
- **A node always opens the wrap that it made for itself.**
- **A data key that this node could open only by a wrap of the withdrawn node waits.** No other key is made in its place. When the node has the key open and the item of the key confirms it, the node makes its own wrap: at once when it took the declaration, and at its next pass when it learned of it from the store.
- **A node that only items leave alone makes no data key:** a key with one holder is lost with that holder.
- **A restore keeps the rule.** It withdraws the board again when the audit log says so, refuses a withdrawn pair as the new node, and names the withdrawn nodes whose wraps the archive has. It leaves none out by itself.

### How far a generation may be above the one below it

This holds for the data key of one KV store, and for one key of a program.

- **A generation is taken when it is at most 1024 above the highest lower one that is taken.** The first is held to the *base*: the greatest of 1, the least generation that the `KeyPlan` names, and the highest one that this process has taken by this rule and opened. The generations that the node can open are looked at from the lowest to the highest, and the first one that is too far ends it.
- **The highest one that is taken is the newest one.** Seals and rotations use it. The others are passed over and reported. They still open what was sealed under them, and that never raises the base.
- **When the node can open none that is near,** it applies the same rule to all generations of the key, and waits for a wrap of the one that it finds. Only when there is none either, and neither the plan nor this process gives a base, does it go up from the lowest one that it can open, or the lowest one there when it opens none. It never starts a second key beside others.
- **Below the base nothing is sealed.** A rotation is the way out.
- **A rotation makes the lowest free number** above the newest one that the node opens and above the base, at most 1024 higher.
- **A rotation says that it is finished,** in a field of its own (`finished`), so that the answer of a release without the field never reads as done. It looks after the new generation is written, so that nothing that came meanwhile is missed. The field speaks of the node that is asked, and says nothing of who made a generation that was there already. The rotation is not finished while something stands at most 1024 above the new number: another node may open that one and bring it back. The answer names it, the operator puts that number into `least_generations`, and rotates again. Something further above is named apart, and that alone does not bring it into the plan. A node that runs may still use it until it starts again, so the operator asks each one.
- **The plan names no least generation above 4294901759.** An entry is never lowered, so 65,536 numbers are always left for rotations.

[A generation that is too far](/reference/signed-config/#a-generation-that-is-too-far) has the cases that an operator meets, and [`sluis key rotate`](/reference/cli/#sluis-key-rotate) the exit codes.

## Consequences

- One command on a board that is left takes a stolen board out, and nothing has to be reviewed first. [The steps after it](/security/incident-response/#a-board) end the rest.
- The number 1024 leaves room for many rotations between two reads of the plan. Reaching the end of the numbers would take about four million steps, each of them a whole data key.
- Every board needs this release, best before it is needed. If a board is already stolen, do not wait: run the command on an updated board, then update the others, and only then put the declaration into the config source and rotate the keys.
- A data key that waits comes back only by a restore with a recovery key. `key check --wraps` reports it until then.
- A data key that the stolen board made before the withdrawal stays in use until it is rotated. The data keys of tenants, grants, cookies and the audit chain have no rotation yet.
- A withdrawal is never taken back. Two operators who withdraw each other's board stop both, and the good one needs a new pair and a restore.
- A withdrawal can come between the moment in which a board looks at the withdrawals and the one in which it writes a wrap. That one wrap goes with the change of the `KeyPlan`.
- Nothing deletes a generation that was passed over. A restore can leave it out.
- A board that starts knows only what the store and the plan say. A generation that left the store and comes back is taken again when the rule admits it, and nothing reports that. So the plan names a good generation after a withdrawal, above each one that a board ever sealed under.
- [REQ-KEYS-105](/requirements/keys/#REQ-KEYS-105) is withdrawn, and [REQ-KEYS-351](/requirements/keys/#REQ-KEYS-351) takes its place.

## Roads not taken

- **Delete the wraps when the item is there, as 0041 says.** An item proves nothing, and a deleted wrap comes back only from an archive.
- **Open a wrap of the withdrawn node when there is no other.** The stolen board could then choose the data key of others. Waiting loses nothing.
- **Remember items as well as declarations.** One that nobody declared would then hold on every board for ever.
- **Sign the declaration.** 0071 decided against it: the path admits it.
- **Refuse a rotation when something stands above it.** Then an item alone could stop every rotation.
- **Call such a rotation finished.** The board that opens the other generation would bring it back.
- **Take the highest generation, however far it is.** Nothing would then keep room for the next rotations.

## Follow-ups

- The rotation of the data keys of tenants, grants, cookies and the audit chain ([#1366](https://github.com/truvity/sluis/issues/1366)).
- Open: a command that removes a generation that was passed over ([#1366](https://github.com/truvity/sluis/issues/1366)).
- Open: the PIN change of 0041 ([#1365](https://github.com/truvity/sluis/issues/1365)).

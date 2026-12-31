---
title: Pairs of keys
description: "List the pairs of the boards and of the recovery key, delete the wraps of a pair that left the plan, and move an installation of an earlier build."
status: partial
---

Every key that sluis stores is closed to **pairs**: an ML-KEM-1024 key and a P-384 key together. Whoever wants to open a data key or an archive must break both ([ADR 0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)). Each board has a pair, and so has each recovery and restore key. The `KeyPlan` and the `BackupPlan` [name them](/reference/signed-config/#the-pairs-of-a-keyplan-and-a-backupplan), and nothing else.

:::caution
**Rehearse a restore before your backup matters.** An installation was moved to pairs on one arm64 test board on 2026-12-28, and restored after that board had lost its data and its keys. Both used test keys, and the recovery pair was a locked file: a recovery pair on a card has not been rehearsed. Make a recovery pair whose private half you can open again: `store restore prepare` takes [the locked file that ritueel makes](/operations/restore/#a-recovery-pair-as-a-locked-file).
:::

A new installation needs [List the pairs](#list-the-pairs) only. An installation of an earlier preview build reads [Move an older installation](#move-an-older-installation) **before** it updates.

## List the pairs

1. **Start key@ on every board.** It makes the board's pair at its first start. A plan with empty `recipients` is fine until then; no data key is made under it.
2. **Read each board's pair** with key@'s check, over a connection that you trust, and compare the `pair label:` with the one that the board itself prints on its console.
3. **Make a pair for each role of the `BackupPlan`**, on a machine that is not a board, and keep each file off the boards. The recovery pair is better kept [in a locked file](/operations/restore/#a-recovery-pair-as-a-locked-file). For a test, this command makes a pair in an open file:

   ```sh
   store restore pair --out recovery-pair.json --output json
   ```

   It prints `pair_public_key`, the public pair, and `pair_label`. The file holds the private halves.
4. **Write the plans.** In the `KeyPlan`, `recipients` lists the labels, `node_keys` the public pair of each board and `recovery_keys` the public pair of each recovery key. The slot map has each board's wrapping key, which is the P-384 half of its pair. In the `BackupPlan`, the `public_key` of every recipient is a public pair.
5. **Run `sluis config check`, and publish both plans** to all boards together. Add no tenant and no KV store until they have arrived.
6. **Check** with `key check --wraps` that no data key lacks a wrap. After a change of the plan the rewrap pass adds the wraps that are missing, at most 60 keys a minute.

A board that joins later, or that lost its pair, takes the same steps 2, 4, 5 and 6.

## Delete the wraps of a pair that left the plan

The wraps for or by a board that you take out of the plan, and those for a recovery key, stay in the store until the `KeyPlan` has `remove_unlisted_wraps: true`. key@ then deletes the wraps for and by **every** pair that the plan does not list.

:::danger
**There is no way back except an archive.** Look at the list of recipients once more before you publish: a board or a recovery key that is missing there loses its wraps.
:::

1. **Every board must run with the new plan.** A board that still has the earlier plan writes the wraps again. Nothing is lost then, but they never stay away.
2. **`key check --wraps` must pass on every board.** Its count `data keys without a wrap for a listed recipient` is 0. It also prints how many wraps are for or by unlisted pairs. **Stop sluis on a board before you take it out of the plan**, if it still runs: what it seals afterwards is lost when an older key generation is retired. Before that, look at its line `data keys that would be lost if the node LABEL left now` on another board: it must be 0. The other boards then have wraps of their own.
3. **Decide what happens to the earlier archives.** An archive from before still holds the wraps, and is the only way back.
4. **Publish the `KeyPlan` with `remove_unlisted_wraps: true`** to all boards together. Each deleted wrap is an audit fact, `key.wrap.remove`.
5. **Wait until `key check --wraps` prints `wraps for or by unlisted pairs: 0`.** key@ begins within a minute or two and cleans at most 60 data keys a minute.

You can leave the switch on. key@ then also deletes the wraps of a pair that leaves the plan later. Take it out before you go back to an earlier plan.

**What key@ does before it deletes.** For each data key, every listed pair must have a wrap by a listed board, and the board must open the one that it made for itself. Then it reads the wraps and the plan again, and deletes in one write that fails when its own wrap has changed. A data key that lacks a wrap gets it first, and is cleaned in a later pass.

**What stays, and why:**

- **The wraps of a data key whose own wrap does not open on this board.** A wrap is damaged then. The audit log has `key.refuse` with `op: rewrap`, and `what` says `wrap-does-not-open`. The log of key@ names the purpose and the generation. `key check` opens no key, so it cannot name the cause: it only shows that the count stays above 0. Another board that opens its own wrap deletes them.
- **`data keys with an unlisted wrap that this node cannot compare`** counts the data keys that this board leaves alone: the plan does not list the board itself, or a wrap is not the one of its address.
- **Wraps of an older form.** key@ never deletes them ([below](#what-is-left-of-the-older-form)).

This protects from now on. Whatever was copied before, from the store or in an archive, still has the wraps that were deleted.

## Move an older installation

An earlier preview build of sluis closed its keys to P-384 keys alone. **This release opens nothing of that form.** It refuses a plan that lists such keys, and key@ does not start with one. So move a test installation with the build that it runs, or a later one that still opens both forms, and only then update. No numbered release opens both: 0.1.0-alpha.1 knows the older form alone, so make an installation of it new, or build a commit from between the two.

1. **Make a backup**, and keep that build: an archive of the older form is opened with it alone.
2. **Move to pairs with the build from before this release.** The copy of this page in that build has the commands. The move ends when `key check --wraps` finds that every data key has a pair wrap for every listed recipient.
3. <a id="delete-the-older-wraps"></a>**Delete the older wraps with that build too**, with `remove_unlisted_wraps: true`. This release leaves them in the store for ever.
4. **Make a new archive and rehearse a restore from it** ([When the node's key is lost](/operations/restore/#when-the-nodes-key-is-lost)).
5. **Update every board** to this release, the card driver too, one board at a time.

**Wraps of the first form for pairs.** The builds that knew pairs before this release made them. This release does not open such a wrap, and there is no move for it: start an installation of such a build new. Its archives are restored with that build alone.

There is no way back to a plan of P-384 keys with this release. Whatever was copied before the move stays open to whoever breaks P-384, and the data keys are the same after it. So an installation that will hold real secrets starts new, with new data keys and with pairs, and does not move to them.

### What is left of the older form

| What | What this release does |
|---|---|
| A `KeyPlan` or a `BackupPlan` with P-384 keys alone | Refuses it, and names the entry and what to list there |
| A wrap for a P-384 key alone, or one of the first form for pairs, in the store | Leaves it as it is. key@ never opens, writes or deletes it. `key check --wraps` counts it in the line `wraps of a form that this release does not open`, and does not fail for it |
| A data key that has only such wraps | Refuses every use of it, and makes no new key in its place. `key check --wraps` fails. Go back to the build from before, which still opens it, and finish the move there |
| An archive that is wrapped for a P-384 key alone | Refuses it by name. Restore it with the build that made it |
| Such wraps inside an archive for pairs | A restore [leaves them out](/operations/restore/#older-wraps-in-an-archive) and says how many |

## Boards of the harness

These are the commands for a board installation made with `just boards-prepare` and `just boards-deploy`.

1. `just boards-recipients` with every board in `SLUIS_BOARDS` prints each `pair label:` and records the public pairs.
2. Write the two pairs of the `BackupPlan` to `$SLUIS_BOARDS_STATE/backup-pairs` (default `.cache/boards/backup-pairs`). `boards-prepare` needs them from the first time on:

   ```text
   restore <public pair>
   recovery <public pair>
   ```

3. `just boards-prepare`, then `just boards-deploy`. The `KeyPlan` lists the recovery pair too, so data keys get a wrap for it.
4. `just boards-key-check` for each board.

To delete the wraps of a pair that left the plan, after `just boards-key-check` has passed for every board of the installation:

```sh
SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS=1 just boards-prepare
just boards-deploy
just boards-key-check
```

The variable is never recorded: the next `boards-prepare` without it makes a plan that deletes nothing. Name every board in `SLUIS_BOARDS` for the deploy. Do not run `just boards-smoke` before the count of unlisted wraps is 0: it reads the same wraps on each board in turn, and fails when one of them is gone.

When a board is replaced with `SLUIS_BOARDS_RECIPIENTS_REPLACE=1`, take the old board's line out of `slot-map` in the state directory too: a plan refuses a slot map entry of a board that it does not list, and names it.

A state directory of an installation with P-384 keys alone is refused. Make that installation new.

## The local installation

A [local installation](/runtimes/local/) is of pairs from its start. A run of an earlier build with P-384 keys alone is refused: `just local-down` ends it. After a pair has left the plan, one command deletes its wraps. It refuses while a data key lacks a wrap, publishes the `KeyPlan` with the switch, and waits until no wrap is left for an unlisted recipient. The run keeps the switch:

```sh
deploy/local/local.sh key-check --wraps
deploy/local/local.sh remove-unlisted-wraps
```

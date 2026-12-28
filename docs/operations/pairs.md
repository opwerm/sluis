---
title: Move an installation to pairs
description: "How an installation whose keys are P-384 keys moves to pairs of an ML-KEM-1024 and a P-384 key: the steps in order, the commands, and the way back."
status: partial
---

A [plan of pairs](/reference/signed-config/#the-two-forms-of-a-keyplan-and-a-backupplan) names, for every board and for every recovery and restore key, a pair of an ML-KEM-1024 key and a P-384 key. Whoever wants to open a data key or an archive must then break both ([ADR 0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)). This page moves an installation that runs on P-384 keys to such a plan.

:::caution
**Do not use a plan of pairs on an installation whose backup matters yet.** The move was run on one arm64 test board on 2026-12-28, and so was a restore after that board had lost its data and its keys. Both used test keys, and the recovery pair was a locked file: a recovery pair on a card has not been rehearsed. Before you move, make a recovery pair whose private half you can open again: `store restore prepare` takes [the locked file that ritueel makes](/operations/restore/#a-recovery-pair-as-a-locked-file).
:::

:::caution
**A plan of pairs must not be listed while an older build still runs.** An older build refuses the document. A program that runs keeps the plan it has, a program that restarts does not start, and an older card driver then releases its PIN to nobody.
:::

## The steps

1. **Make a backup**, and list a recovery key first if there is none ([The backup recovery key](/runtimes/bare-metal/#the-backup-recovery-key)). This matters most for an installation of one board.
2. **Update every board** to this release, the card driver too, one board at a time, with the plan you have. Each board makes its pair when key@ starts. A board of this release opens the older wraps, and makes no pair wrap until a plan lists pairs.
3. **Read each board's pair** with key@'s check, over a connection that you trust, and compare the `pair label:` with the one that the board itself prints on its console.
4. **Only when no older build is left**, publish the new `KeyPlan` and `BackupPlan` to all boards together. Add no tenant and no KV store until the plans have arrived: two boards that make the first key of one name, one with each plan, would not see each other.
5. **Wait for the rewrap pass.** It adds a pair wrap for every listed recipient to every data key, at most 60 keys a minute. The older wraps stay.
6. **Check** with `key check --wraps` that no data key lacks a wrap, and that none has only an older wrap.
7. **Delete the older wraps** ([below](#delete-the-older-wraps)). Until then whoever breaks P-384 alone can open them.
8. **Make a new archive and rehearse a restore from it** ([A restore with pairs](/operations/restore/#a-restore-with-pairs)).
9. A later release will refuse the older wraps and archives. It is not built.

A node that moved to pairs keeps its older wraps until step 7. When such a node is stolen, a restore leaves out both of its labels ([When the node was stolen](/operations/restore/#when-the-node-was-stolen)).

## Delete the older wraps

The older wraps are for recipients that the plan of pairs does not list. With `remove_unlisted_wraps: true` in the `KeyPlan`, key@ deletes **every** wrap for a recipient that the plan does not list.

:::danger
**There is no way back except an archive.** Look at the list of recipients once more before you publish: a board or a recovery key that is missing there loses its wraps.
:::

1. **Every board must run with the plan of pairs.** A board that still has the older plan writes the older wraps again. Nothing is lost then, but they never stay away.
2. **`key check --wraps` must pass on every board.** Its count `data keys without a wrap for a listed recipient` is 0, and so is `data keys with only an older wrap for a listed recipient`. It also prints how many wraps are for unlisted recipients.
3. **Decide what happens to the older archives.** An archive from before still holds the older wraps, and is the only way back. Keep it or delete it knowingly: whoever has it and breaks P-384 can open the data keys.
4. **Load the new audit catalogue** if you have not done it for this release. Each deleted wrap is a fact, `key.wrap.remove`.
5. **Publish the `KeyPlan` with `remove_unlisted_wraps: true`** to all boards together.
6. **Wait until `key check --wraps` prints `wraps for unlisted recipients: 0`.** key@ begins within a minute or two and opens at most 60 wraps a minute, two for each data key, so it cleans about 30 data keys a minute.

A build from before this switch refuses a `KeyPlan` that has it, so update every board first. You can leave the switch on. key@ then also deletes the wraps of a board that leaves the plan later. Take it out before you go back to an older plan.

**What key@ does before it deletes.** For each data key, every listed recipient must have a wrap. The board opens its own pair wrap and its own older wrap and compares the two keys. Then it reads the wraps and the plan again, and deletes in one write that fails when its own wrap has changed. A key that lacks a wrap gets it first, and is cleaned in a later pass.

**What stays, and why:**

- **`data keys with an unlisted wrap that this node cannot compare`** counts keys for which this board has no older wrap. It cannot know that the older wraps hold the same key, so it leaves them. A board that has an older wrap of the key deletes them. When no board has one, as after a restore onto a new node, they stay. A restore can [leave them out](/operations/restore/#a-restore-with-pairs).
- **The two wraps of a board hold different keys, or one does not open.** Then two boards made a key under one name while the plans were changing, or a wrap is damaged. key@ deletes no wrap of that key. The audit log has `key.refuse` with `op: rewrap`, and `what` says `wraps-differ` or `wrap-does-not-open`. The log of key@ names the purpose and the generation. `key check` opens no key, so it cannot name the cause: it only shows that the count stays above 0. Do not remove such wraps by hand: something may be sealed with the other key.

This protects from now on. **Whatever was copied before stays open to whoever breaks P-384**: a copy of the store, or an older archive. The data keys themselves are the same. So an installation that will hold real secrets starts with new data keys and with pairs, and does not move to them.

## The new plans

In the `KeyPlan`, `recipients` lists the labels, `node_keys` the public pair of each board and `recovery_keys` the public pair of each recovery key. The slot map does not change: each board's wrapping key is the P-384 half of its pair. In the `BackupPlan`, the `public_key` of every recipient is a pair ([The two forms](/reference/signed-config/#the-two-forms-of-a-keyplan-and-a-backupplan)). Both plans change together. `sluis config check` judges them before they are published.

Make a pair for each role of the `BackupPlan`, on a machine that is not a board, and keep each file off the boards:

```sh
store restore pair --out recovery-pair.json --output json
store restore pair --out restore-pair.json --output json
```

Each command prints `pair_public_key`, the public pair, and `pair_label`. The files hold the private halves.

## Boards of the harness

These are the commands for a board installation made with `just boards-prepare` and `just boards-deploy`.

1. Step 2: deploy as always. A deploy changes no plan by itself.
2. Step 3: `just boards-recipients` with every board in `SLUIS_BOARDS` prints each `pair label:` and records the public pairs.
3. Write the two pairs of the `BackupPlan` to `$SLUIS_BOARDS_STATE/backup-pairs` (default `.cache/boards/backup-pairs`):

   ```text
   restore <public pair>
   recovery <public pair>
   ```

4. Step 4:

   ```sh
   SLUIS_BOARDS_KEY_FORM=pair just boards-recipients
   just boards-prepare
   just boards-deploy
   ```

   `recipients` writes nothing, and names the board, when one board of the installation has given no pair. The `KeyPlan` of pairs lists the recovery pair too, so data keys get a wrap for it.
5. Step 6: `just boards-key-check` for each board.
6. Step 7, after `just boards-key-check` has passed for every board of the installation:

   ```sh
   SLUIS_BOARDS_REMOVE_UNLISTED_WRAPS=1 just boards-prepare
   just boards-deploy
   just boards-key-check
   ```

   The variable is never recorded: the next `boards-prepare` without it makes a plan that deletes nothing. Name every board in `SLUIS_BOARDS` for the deploy. Do not run `just boards-smoke` before the count of unlisted wraps is 0: it reads the same wraps on each board in turn, and fails when one of them is gone.

The installation then stays on pairs: the form is recorded in the state directory, and later runs need no variable. When a board is replaced with `SLUIS_BOARDS_RECIPIENTS_REPLACE=1`, take the old board's line out of `slot-map` in the state directory too; a plan of pairs refuses a slot map entry of a board it does not list, and names it.

## The local installation

A new [local installation](/runtimes/local/) is of pairs. One of P-384 keys, started with `SLUIS_LOCAL_KEY_FORM=p384`, moves with one command. It lists key@'s pair, puts pairs into both plans, publishes them and waits until key@ says it is listed:

```sh
deploy/local/local.sh move-to-pairs --restore <public pair> <recovery public pair>
deploy/local/local.sh key-check --wraps
```

Every P-384 recovery key that the `KeyPlan` lists needs a recovery pair among the arguments. Without `--restore` the restore role gets a pair whose private half nobody holds. The command removes no wrap.

Step 7 is a command of its own. It refuses while a data key lacks a wrap, publishes the `KeyPlan` with the switch, and waits until no wrap is left for an unlisted recipient. The run keeps the switch:

```sh
deploy/local/local.sh remove-older-wraps
```

## The way back

- **Before step 4** there is nothing to undo.
- **Until step 7**, publish the earlier `KeyPlan` and `BackupPlan` again. key@ opens both forms of a wrap under both plans. The rewrap pass adds the older wraps that are missing: the data keys made since step 4 have only pair wraps until it has passed, so wait for `key check --wraps` to find none lacking. On the boards of the harness: `SLUIS_BOARDS_KEY_FORM=p384 just boards-recipients`, then `boards-prepare` and `boards-deploy`.
- **After step 7** the only way back is a restore from an archive that was made before it. Such an archive brings the older wraps back, also when you did not want them: with the switch on, the next pass deletes those that a board can compare.

An archive that was made for pairs still needs a pair file to be opened.

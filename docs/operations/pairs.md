---
title: Move an installation to pairs
description: "How an installation whose keys are P-384 keys moves to pairs of an ML-KEM-1024 and a P-384 key: the steps in order, the commands, and the way back."
status: partial
---

A [plan of pairs](/reference/signed-config/#the-two-forms-of-a-keyplan-and-a-backupplan) names, for every board and for every recovery and restore key, a pair of an ML-KEM-1024 key and a P-384 key. Whoever wants to open a data key or an archive must then break both ([ADR 0101](/decisions/0101-stored-keys-are-closed-to-a-pair-of-a-post-quantum-key-and-a-p-384-key/)). This page moves an installation that runs on P-384 keys to such a plan.

:::caution
**Do not use a plan of pairs on an installation whose backup matters yet.** `store restore` opens a recovery key that is a pair only from an unlocked [pair file](/reference/cli/#store-restore-pair). A file locked with a passphrase is not read yet.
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
7. **Delete the older wraps.** The tool for this is not built yet. Until then the older wraps stay, and whoever breaks P-384 alone can open them.
8. **Make a new archive and rehearse a restore from it** ([A restore with pairs](/operations/restore/#a-restore-with-pairs)).
9. A later release will refuse the older wraps and archives. It is not built.

A node that moved to pairs keeps its older wraps until step 7. When such a node is stolen, a restore leaves out both of its labels ([When the node was stolen](/operations/restore/#when-the-node-was-stolen)).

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

The installation then stays on pairs: the form is recorded in the state directory, and later runs need no variable. When a board is replaced with `SLUIS_BOARDS_RECIPIENTS_REPLACE=1`, take the old board's line out of `slot-map` in the state directory too; a plan of pairs refuses a slot map entry of a board it does not list, and names it.

## The local installation

A new [local installation](/runtimes/local/) is of pairs. One of P-384 keys, started with `SLUIS_LOCAL_KEY_FORM=p384`, moves with one command. It lists key@'s pair, puts pairs into both plans, publishes them and waits until key@ says it is listed:

```sh
deploy/local/local.sh move-to-pairs --restore <public pair> <recovery public pair>
deploy/local/local.sh key-check --wraps
```

Every P-384 recovery key that the `KeyPlan` lists needs a recovery pair among the arguments. Without `--restore` the restore role gets a pair whose private half nobody holds. The command removes no wrap.

## The way back

- **Before step 4** there is nothing to undo.
- **Until step 7**, publish the earlier `KeyPlan` and `BackupPlan` again. key@ opens both forms of a wrap under both plans. The rewrap pass adds the older wraps that are missing: the data keys made since step 4 have only pair wraps until it has passed, so wait for `key check --wraps` to find none lacking. On the boards of the harness: `SLUIS_BOARDS_KEY_FORM=p384 just boards-recipients`, then `boards-prepare` and `boards-deploy`.
- **After step 7** the way back is a restore from an archive.

An archive that was made for pairs still needs a pair file to be opened.

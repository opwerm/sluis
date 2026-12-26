---
title: Restore from a backup
description: "The steps of a restore: stop, empty the target, plan, apply, start, what a lost node needs, and what does not come back."
status: partial
---

A restore writes a [backup archive](/reference/backup-archive/) into an **empty** target with `store restore plan` and `apply`, while store@ and every actor are stopped. The commands and their exit codes are in the [command reference](/reference/cli/#store-restore-plan); the reasons are in [ADR 0089](/decisions/0089-a-restore-is-a-one-shot-command-of-the-store-binary-run-with-store-stopped-into-an-empty-target/) and [ADR 0091](/decisions/0091-a-restore-applies-later-withdrawals-and-may-lose-the-nodes-key/).

## Before you start

You can restore only when you have all of these:

- **A node that can open the data keys.** Either a node that the target's KeyPlan lists still has its private key, or you [wrap the data keys for a new node](#when-the-nodes-key-is-lost) with the backup recovery key.
- **The archive**, in a folder as `<boundary>/<name>.sluis-backup`. It is at most 8 MiB, of the same boundary, and of this release or an older one.
- **A private key of a recipient** of the archive, P-384 in PKCS#8 DER. A key on a card or in a KMS cannot be used yet, so a restore needs a software key that was a recipient when the archive was made.
- **The SHA-384 of the archive**, from the audit fact `backup.completed` that names it. Take it from the audit log, not from the file: the archive does not say who wrote it.
- **The target's configuration**, its secrets and the same release or a newer one.

## What you lose

- **Everyone signs in again.** Sessions, refresh tokens, grants and replay guards are not in an archive.
- **Everything since the archive is gone**: values written, and accounts and clients added.
- **What was revoked or erased since the archive comes back.** The roll-forward from the audit log is not built. Read the log from the archive's time, and revoke and erase again before users are let in.
- **A value that changed after the archive is the old one.** A secret that was made at its provider after the archive is not in sluis: rotate it.

## When the node's key is lost

The recovery key stays on your own machine. It is never copied to a node.

1. **On the new node**, with store@ stopped, start key@ once. It makes its wrapping key and stops before it writes to the store. `key check` then prints the wrapping public key and its id.
2. **List that thumbprint** as a recipient in the target's KeyPlan.
3. **On the node, make a P-384 key pair for this restore alone.** Its public half goes to your machine; its private half, in PKCS#8 DER, stays on the node.
4. **On your machine**, run [`store restore prepare`](/reference/cli/#store-restore-prepare) with the recovery key, the two public keys and the thumbprint typed from the node's console. Keep the SHA-384 of the document that it prints.
5. **Copy the document to the node.** In the steps below, `--identity` is then the private key of step 3, and `--prepared FILE --expect-prepared-sha384 HEX` takes the place of `--without-log`.
6. **After the start**, revoke the token keys of the lost node with `sluis key revoke`, reason `lost-board`: until then the new key waits to sign. Then delete the private key of step 3.

## Steps

1. **Stop** store@ and every actor. Keep running the engine of the durable and temp stores, their drivers, the config source, the secret source and the audit transport. The transport must take facts of the actor `store`.
2. **Empty the target.** Wipe the data of the durable store and of the temp store, and delete the `job-state.json` of exporter@. Keep the key volumes, the backups and the audit log. A restore never writes over an item; a target that is not empty is refused.
3. **Start the durable driver with `--allow-restore`**, for this time only. Without it `apply` refuses before the first write.
4. **Plan.** Nothing is written.

   ```
   store restore plan --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX --without-log
   ```

   Check the archive's name and time, the boundary, the items of each kind and the word `empty` for the target. Keep the **plan digest**.
5. **Apply**, with the same flags and the digest of the plan.

   ```
   store restore apply --bootstrap FILE --from DIR --identity FILE --expect-sha384 HEX --without-log --plan-digest HEX
   ```

   It writes the items, reads them all back, records `restore.completed` and opens the store. If it stops, the store stays closed to writes; [the exit code](/reference/cli/#store-restore-apply) says whether to run it again or to wipe the target and start over.
6. **Start the durable driver again without `--allow-restore`.**
7. **Start store@**, then the other actors.
8. **Give each KV store a new data key** with `sluis key rotate`.
9. **Wait one hour** before users are let in, so that no spent grant or replayed request is accepted again.
10. **Revoke and erase again** what was revoked or erased after the archive (see above).

## Try it on the local installation

`just local-restore-smoke` does the [steps](#steps) on the [local installation](/contributing/local-harness/), with the node's key kept: it **deletes the data of the local run's stores**, restores them from an archive it made and compares every item. The same steps by hand are `deploy/local/local.sh restore-window`, `restore plan`, `restore apply` and `restore-end`.
